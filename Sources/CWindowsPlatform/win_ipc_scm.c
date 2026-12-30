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

#include <winsock2.h>
#include <windows.h>
#include <sddl.h>
#include <wintrust.h>
#include <softpub.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "oc_windows_platform.h"

static wchar_t *ipc_utf8_to_wide(const char *s) {
    if (!s) return NULL;
    int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);
    if (needed <= 0) return NULL;
    wchar_t *out = (wchar_t *)calloc((size_t)needed, sizeof(wchar_t));
    if (!out) return NULL;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, out, needed) <= 0) {
        free(out);
        return NULL;
    }
    return out;
}

static char *ipc_wide_to_utf8(const wchar_t *w) {
    if (!w) return NULL;
    int needed = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (needed <= 0) return NULL;
    char *out = (char *)calloc((size_t)needed, 1);
    if (!out) return NULL;
    if (WideCharToMultiByte(CP_UTF8, 0, w, -1, out, needed, NULL, NULL) <= 0) {
        free(out);
        return NULL;
    }
    return out;
}

static void ipc_write_err(char *buf, size_t len, const char *msg) {
    if (!buf || len == 0) return;
    strncpy_s(buf, len, msg ? msg : "unknown error", _TRUNCATE);
}

/* ---------- Named Pipe Server ---------- */

int oc_win_pipe_server_create(const char *pipe_name_utf8, int first_instance, oc_win_pipe_handle *out_handle) {
    if (!pipe_name_utf8 || !out_handle) return OC_WIN_ERR_INVALID;
    *out_handle = NULL;
    wchar_t *wname = ipc_utf8_to_wide(pipe_name_utf8);
    if (!wname) return OC_WIN_ERR_INVALID;

    /* Explicit DACL: SYSTEM/Admins full control, Interactive Users read/write ONLY (no FILE_CREATE_PIPE_INSTANCE). */
    PSECURITY_DESCRIPTOR sd = NULL;
    const wchar_t *sddl = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, NULL)) {
        free(wname);
        return OC_WIN_ERR_OS;
    }

    SECURITY_ATTRIBUTES sa;
    ZeroMemory(&sa, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    DWORD open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if (first_instance) open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;

    HANDLE h = CreateNamedPipeW(
        wname,
        open_mode,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_UNLIMITED_INSTANCES,
        65536,
        65536,
        5000,
        &sa
    );
    DWORD err = (h == INVALID_HANDLE_VALUE) ? GetLastError() : 0;
    LocalFree(sd);
    free(wname);
    if (h == INVALID_HANDLE_VALUE) {
        return (err == ERROR_ACCESS_DENIED) ? OC_WIN_ERR_ACCESS : OC_WIN_ERR_BUSY;
    }
    *out_handle = (oc_win_pipe_handle)h;
    return OC_WIN_OK;
}

int oc_win_pipe_server_accept(oc_win_pipe_handle handle, oc_win_pipe_client_info *out_client) {
    if (!handle || !out_client) return OC_WIN_ERR_INVALID;
    ZeroMemory(out_client, sizeof(*out_client));
    HANDLE h = (HANDLE)handle;

    OVERLAPPED ov;
    ZeroMemory(&ov, sizeof(ov));
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ov.hEvent) return OC_WIN_ERR_OS;

    BOOL connected = ConnectNamedPipe(h, &ov);
    int timed_out = 0;
    if (!connected) {
        DWORD err = GetLastError();
        if (err == ERROR_PIPE_CONNECTED) {
            connected = TRUE;
        } else if (err == ERROR_IO_PENDING) {
            DWORD wait = WaitForSingleObject(ov.hEvent, 500);
            if (wait == WAIT_OBJECT_0) {
                DWORD dummy = 0;
                connected = GetOverlappedResult(h, &ov, &dummy, FALSE);
            } else if (wait == WAIT_TIMEOUT) {
                CancelIo(h);
                DWORD dummy = 0;
                if (GetOverlappedResult(h, &ov, &dummy, TRUE)) {
                    connected = TRUE;
                } else {
                    timed_out = 1;
                }
            }
        }
    }
    CloseHandle(ov.hEvent);
    if (timed_out) return OC_WIN_ERR_TIMEOUT;
    if (!connected) return OC_WIN_ERR_IO;

    ULONG cpid = 0;
    if (GetNamedPipeClientProcessId(h, &cpid)) {
        out_client->pid = (uint32_t)cpid;
    }

    /* Impersonate ONLY to extract SID and Logon LUID, then immediately RevertToSelf. */
    if (!ImpersonateNamedPipeClient(h)) {
        DisconnectNamedPipe(h);
        return OC_WIN_ERR_ACCESS;
    }
    HANDLE tok = NULL;
    BOOL got_tok = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE, TRUE, &tok);
    int rc = OC_WIN_ERR_ACCESS;
    if (got_tok && tok) {
        DWORD needed = 0;
        GetTokenInformation(tok, TokenUser, NULL, 0, &needed);
        TOKEN_USER *tu = (TOKEN_USER *)calloc(1, needed);
        if (tu && GetTokenInformation(tok, TokenUser, tu, needed, &needed)) {
            LPWSTR wsid = NULL;
            if (ConvertSidToStringSidW(tu->User.Sid, &wsid)) {
                char *u8 = ipc_wide_to_utf8(wsid);
                LocalFree(wsid);
                if (u8) {
                    strncpy_s(out_client->sid, sizeof(out_client->sid), u8, _TRUNCATE);
                    free(u8);
                    rc = OC_WIN_OK;
                }
            }
        }
        free(tu);

        TOKEN_STATISTICS stats;
        DWORD st_len = sizeof(stats);
        if (GetTokenInformation(tok, TokenStatistics, &stats, sizeof(stats), &st_len)) {
            out_client->logon_luid = ((uint64_t)(uint32_t)stats.AuthenticationId.HighPart << 32) |
                                     (uint64_t)stats.AuthenticationId.LowPart;
        }
        if (rc == OC_WIN_OK) {
            HANDLE dup = NULL;
            if (DuplicateTokenEx(tok, TOKEN_IMPERSONATE | TOKEN_QUERY, NULL, SecurityImpersonation, TokenImpersonation, &dup)) {
                out_client->impersonation_token = (void *)dup;
            }
        }
        CloseHandle(tok);
    }
    RevertToSelf();

    if (rc != OC_WIN_OK) {
        if (out_client->impersonation_token) {
            CloseHandle((HANDLE)out_client->impersonation_token);
            out_client->impersonation_token = NULL;
        }
        DisconnectNamedPipe(h);
    }
    return rc;
}

void oc_win_pipe_close_token(void *token) {
    if (token) {
        CloseHandle((HANDLE)token);
    }
}

void oc_win_pipe_server_disconnect(oc_win_pipe_handle handle) {
    if (!handle) return;
    /* Wait for the client to read all queued response bytes before disconnecting. */
    (void)FlushFileBuffers((HANDLE)handle);
    DisconnectNamedPipe((HANDLE)handle);
}

/* ---------- Named Pipe Client ---------- */

int oc_win_pipe_client_connect_ex(const char *pipe_name_utf8, uint32_t timeout_ms, int allow_impersonation, oc_win_pipe_handle *out_handle) {
    if (!pipe_name_utf8 || !out_handle) return OC_WIN_ERR_INVALID;
    *out_handle = NULL;
    wchar_t *wname = ipc_utf8_to_wide(pipe_name_utf8);
    if (!wname) return OC_WIN_ERR_INVALID;

    DWORD sqos_level = allow_impersonation ? SECURITY_IMPERSONATION : SECURITY_IDENTIFICATION;
    ULONGLONG start = GetTickCount64();
    HANDLE h = INVALID_HANDLE_VALUE;
    while (1) {
        h = CreateFileW(
            wname,
            GENERIC_READ | GENERIC_WRITE,
            0,
            NULL,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | sqos_level,
            NULL
        );
        if (h != INVALID_HANDLE_VALUE) break;
        DWORD err = GetLastError();
        if (err == ERROR_PIPE_BUSY) {
            ULONGLONG elapsed = GetTickCount64() - start;
            if (elapsed >= timeout_ms) { free(wname); return OC_WIN_ERR_TIMEOUT; }
            DWORD rem = (DWORD)(timeout_ms - elapsed);
            (void)WaitNamedPipeW(wname, rem > 250 ? 250 : rem);
            continue;
        }
        free(wname);
        if (err == ERROR_FILE_NOT_FOUND) return OC_WIN_ERR_NOT_FOUND;
        if (err == ERROR_ACCESS_DENIED) return OC_WIN_ERR_ACCESS;
        return OC_WIN_ERR_IO;
    }
    free(wname);
    *out_handle = (oc_win_pipe_handle)h;
    return OC_WIN_OK;
}

int oc_win_pipe_client_connect(const char *pipe_name_utf8, uint32_t timeout_ms, oc_win_pipe_handle *out_handle) {
    return oc_win_pipe_client_connect_ex(pipe_name_utf8, timeout_ms, 0, out_handle);
}

static int verify_authenticode_file(const wchar_t *wpath) {
    WINTRUST_FILE_INFO file_info;
    ZeroMemory(&file_info, sizeof(file_info));
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = wpath;

    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wt;
    ZeroMemory(&wt, sizeof(wt));
    wt.cbStruct = sizeof(wt);
    wt.dwUIChoice = WTD_UI_NONE;
    wt.fdwRevocationChecks = WTD_REVOKE_NONE;
    wt.dwUnionChoice = WTD_CHOICE_FILE;
    wt.pFile = &file_info;
    wt.dwStateAction = WTD_STATEACTION_VERIFY;

    LONG status = WinVerifyTrust(NULL, &policy, &wt);
    wt.dwStateAction = WTD_STATEACTION_CLOSE;
    (void)WinVerifyTrust(NULL, &policy, &wt);
    return (status == ERROR_SUCCESS) ? OC_WIN_OK : OC_WIN_ERR_TRUST;
}

int oc_win_pipe_client_verify_service_server(
    oc_win_pipe_handle handle,
    const char *service_name_utf8,
    const char *expected_dir_prefix_utf8,
    int require_valid_signature,
    char *err_buf,
    size_t err_len
) {
    if (!handle || !service_name_utf8) {
        ipc_write_err(err_buf, err_len, "Invalid arguments");
        return OC_WIN_ERR_INVALID;
    }
    ULONG server_pid = 0;
    if (!GetNamedPipeServerProcessId((HANDLE)handle, &server_pid) || server_pid == 0) {
        ipc_write_err(err_buf, err_len, "Failed to query named pipe server PID");
        return OC_WIN_ERR_TRUST;
    }

    uint32_t svc_state = 0, svc_pid = 0;
    int qrc = oc_win_service_query_state(service_name_utf8, &svc_state, &svc_pid);
    if (qrc != OC_WIN_OK || svc_state != SERVICE_RUNNING || svc_pid == 0) {
        ipc_write_err(err_buf, err_len, "TunvireoVPN service is not running in SCM");
        return OC_WIN_ERR_TRUST;
    }
    if (svc_pid != (uint32_t)server_pid) {
        ipc_write_err(err_buf, err_len, "Named pipe server PID does not match registered SCM service PID");
        return OC_WIN_ERR_TRUST;
    }

    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, server_pid);
    if (!proc) {
        /* Unprivileged users may not open SYSTEM process handle directly; SCM PID match already confirmed. */
        if (require_valid_signature) {
            ipc_write_err(err_buf, err_len, "Cannot inspect server executable for signature verification");
            return OC_WIN_ERR_TRUST;
        }
        return OC_WIN_OK;
    }
    wchar_t img_path[MAX_PATH * 2];
    DWORD img_len = _countof(img_path);
    BOOL got_path = QueryFullProcessImageNameW(proc, 0, img_path, &img_len);
    CloseHandle(proc);
    if (!got_path) {
        ipc_write_err(err_buf, err_len, "Failed to query service executable image path");
        return OC_WIN_ERR_TRUST;
    }

    if (expected_dir_prefix_utf8 && expected_dir_prefix_utf8[0] != '\0') {
        wchar_t *wprefix = ipc_utf8_to_wide(expected_dir_prefix_utf8);
        if (!wprefix) return OC_WIN_ERR_INVALID;
        size_t plen = wcslen(wprefix);
        int match = (_wcsnicmp(img_path, wprefix, plen) == 0);
        free(wprefix);
        if (!match) {
            ipc_write_err(err_buf, err_len, "Service executable path is outside trusted directory");
            return OC_WIN_ERR_TRUST;
        }
    }

    if (require_valid_signature) {
        if (verify_authenticode_file(img_path) != OC_WIN_OK) {
            ipc_write_err(err_buf, err_len, "Service executable Authenticode signature check failed");
            return OC_WIN_ERR_TRUST;
        }
    }
    return OC_WIN_OK;
}

int oc_win_pipe_read_exact(oc_win_pipe_handle handle, uint8_t *buf, size_t len, uint32_t timeout_ms) {
    if (!handle || (!buf && len > 0)) return OC_WIN_ERR_INVALID;
    HANDLE h = (HANDLE)handle;
    size_t total = 0;
    ULONGLONG start = GetTickCount64();

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ev) return OC_WIN_ERR_OS;

    while (total < len) {
        ULONGLONG elapsed = GetTickCount64() - start;
        if (elapsed >= timeout_ms) { CloseHandle(ev); return OC_WIN_ERR_TIMEOUT; }
        DWORD rem = (DWORD)(timeout_ms - elapsed);

        ResetEvent(ev);
        OVERLAPPED ov;
        ZeroMemory(&ov, sizeof(ov));
        ov.hEvent = ev;

        DWORD chunk = (DWORD)((len - total > 65536) ? 65536 : (len - total));
        DWORD got = 0;
        BOOL ok = ReadFile(h, buf + total, chunk, &got, &ov);
        if (!ok) {
            DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING) {
                CloseHandle(ev);
                return OC_WIN_ERR_IO;
            }
            DWORD w = WaitForSingleObject(ev, rem);
            if (w != WAIT_OBJECT_0) {
                CancelIo(h);
                DWORD cancel_dummy = 0;
                (void)GetOverlappedResult(h, &ov, &cancel_dummy, TRUE);
                CloseHandle(ev);
                return OC_WIN_ERR_TIMEOUT;
            }
            if (!GetOverlappedResult(h, &ov, &got, FALSE)) {
                CloseHandle(ev);
                return OC_WIN_ERR_IO;
            }
        }
        if (got == 0) {
            CloseHandle(ev);
            return OC_WIN_ERR_IO;
        }
        total += got;
    }
    CloseHandle(ev);
    return OC_WIN_OK;
}

int oc_win_pipe_write_exact(oc_win_pipe_handle handle, const uint8_t *buf, size_t len, uint32_t timeout_ms) {
    if (!handle || (!buf && len > 0)) return OC_WIN_ERR_INVALID;
    HANDLE h = (HANDLE)handle;
    size_t total = 0;
    ULONGLONG start = GetTickCount64();

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ev) return OC_WIN_ERR_OS;

    while (total < len) {
        ULONGLONG elapsed = GetTickCount64() - start;
        if (elapsed >= timeout_ms) { CloseHandle(ev); return OC_WIN_ERR_TIMEOUT; }
        DWORD rem = (DWORD)(timeout_ms - elapsed);

        ResetEvent(ev);
        OVERLAPPED ov;
        ZeroMemory(&ov, sizeof(ov));
        ov.hEvent = ev;

        DWORD chunk = (DWORD)((len - total > 65536) ? 65536 : (len - total));
        DWORD put = 0;
        BOOL ok = WriteFile(h, buf + total, chunk, &put, &ov);
        if (!ok) {
            DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING) {
                CloseHandle(ev);
                return OC_WIN_ERR_IO;
            }
            DWORD w = WaitForSingleObject(ev, rem);
            if (w != WAIT_OBJECT_0) {
                CancelIo(h);
                DWORD cancel_dummy = 0;
                (void)GetOverlappedResult(h, &ov, &cancel_dummy, TRUE);
                CloseHandle(ev);
                return OC_WIN_ERR_TIMEOUT;
            }
            if (!GetOverlappedResult(h, &ov, &put, FALSE)) {
                CloseHandle(ev);
                return OC_WIN_ERR_IO;
            }
        }
        if (put == 0) {
            CloseHandle(ev);
            return OC_WIN_ERR_IO;
        }
        total += put;
    }
    CloseHandle(ev);
    return OC_WIN_OK;
}

void oc_win_pipe_close(oc_win_pipe_handle handle) {
    if (handle) CloseHandle((HANDLE)handle);
}

/* ---------- Service Control Manager (SCM) ---------- */

static SERVICE_STATUS_HANDLE g_svc_status_handle = NULL;
static SERVICE_STATUS g_svc_status;
static oc_win_service_start_fn g_svc_start_fn = NULL;
static oc_win_service_stop_fn g_svc_stop_fn = NULL;
static void *g_svc_ctx = NULL;
static wchar_t g_svc_name[128];

static void set_svc_state(DWORD state, DWORD win32_err, DWORD wait_hint) {
    if (!g_svc_status_handle) return;
    g_svc_status.dwCurrentState = state;
    g_svc_status.dwWin32ExitCode = win32_err;
    g_svc_status.dwWaitHint = wait_hint;
    if (state == SERVICE_START_PENDING) {
        g_svc_status.dwControlsAccepted = 0;
    } else if (state == SERVICE_RUNNING) {
        g_svc_status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    } else {
        g_svc_status.dwControlsAccepted = 0;
    }
    g_svc_status.dwCheckPoint = (state == SERVICE_RUNNING || state == SERVICE_STOPPED) ? 0 : (g_svc_status.dwCheckPoint + 1);
    SetServiceStatus(g_svc_status_handle, &g_svc_status);
}

void oc_win_service_signal_running(void) {
    set_svc_state(SERVICE_RUNNING, NO_ERROR, 0);
}

static DWORD WINAPI svc_ctrl_handler(DWORD ctrl, DWORD evt_type, LPVOID evt_data, LPVOID ctx) {
    (void)evt_type; (void)evt_data; (void)ctx;
    switch (ctrl) {
        case SERVICE_CONTROL_STOP:
        case SERVICE_CONTROL_SHUTDOWN:
            set_svc_state(SERVICE_STOP_PENDING, NO_ERROR, 75000);
            if (g_svc_stop_fn) g_svc_stop_fn(g_svc_ctx);
            return NO_ERROR;
        case SERVICE_CONTROL_INTERROGATE:
            return NO_ERROR;
        default:
            return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

static VOID WINAPI svc_main(DWORD argc, LPWSTR *argv) {
    (void)argc; (void)argv;
    ZeroMemory(&g_svc_status, sizeof(g_svc_status));
    g_svc_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svc_status_handle = RegisterServiceCtrlHandlerExW(g_svc_name, svc_ctrl_handler, NULL);
    if (!g_svc_status_handle) return;

    set_svc_state(SERVICE_START_PENDING, NO_ERROR, 10000);
    int rc = g_svc_start_fn ? g_svc_start_fn(g_svc_ctx) : OC_WIN_ERR_INVALID;
    set_svc_state(SERVICE_STOPPED, (rc == OC_WIN_OK) ? NO_ERROR : ERROR_SERVICE_SPECIFIC_ERROR, 0);
}

int oc_win_service_run(
    const char *service_name_utf8,
    oc_win_service_start_fn on_start,
    oc_win_service_stop_fn on_stop,
    void *ctx
) {
    if (!service_name_utf8 || !on_start) return OC_WIN_ERR_INVALID;
    wchar_t *wname = ipc_utf8_to_wide(service_name_utf8);
    if (!wname) return OC_WIN_ERR_INVALID;
    wcsncpy_s(g_svc_name, _countof(g_svc_name), wname, _TRUNCATE);
    free(wname);

    g_svc_start_fn = on_start;
    g_svc_stop_fn = on_stop;
    g_svc_ctx = ctx;

    SERVICE_TABLE_ENTRYW table[2];
    ZeroMemory(table, sizeof(table));
    table[0].lpServiceName = g_svc_name;
    table[0].lpServiceProc = svc_main;

    if (!StartServiceCtrlDispatcherW(table)) {
        DWORD err = GetLastError();
        if (err == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
            return OC_WIN_ERR_NOT_FOUND;
        }
        return OC_WIN_ERR_OS;
    }
    return OC_WIN_OK;
}

int oc_win_service_query_state(const char *service_name_utf8, uint32_t *out_state, uint32_t *out_pid) {
    if (!service_name_utf8 || !out_state || !out_pid) return OC_WIN_ERR_INVALID;
    *out_state = 0;
    *out_pid = 0;
    wchar_t *wname = ipc_utf8_to_wide(service_name_utf8);
    if (!wname) return OC_WIN_ERR_INVALID;

    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) { free(wname); return OC_WIN_ERR_ACCESS; }
    SC_HANDLE svc = OpenServiceW(scm, wname, SERVICE_QUERY_STATUS);
    free(wname);
    if (!svc) {
        DWORD err = GetLastError();
        CloseServiceHandle(scm);
        return (err == ERROR_SERVICE_DOES_NOT_EXIST) ? OC_WIN_ERR_NOT_FOUND : OC_WIN_ERR_ACCESS;
    }
    SERVICE_STATUS_PROCESS ssp;
    DWORD needed = 0;
    BOOL ok = QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &needed);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    if (!ok) return OC_WIN_ERR_OS;
    *out_state = (uint32_t)ssp.dwCurrentState;
    *out_pid = (uint32_t)ssp.dwProcessId;
    return OC_WIN_OK;
}

#endif /* _WIN32 */
