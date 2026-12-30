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
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shlobj.h>
#include <sddl.h>
#include <aclapi.h>
#include <wincred.h>
#include <wintrust.h>
#include <softpub.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "oc_windows_platform.h"

/* ---------- String & JSON helpers ---------- */

static wchar_t *utf8_to_wide(const char *s) {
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

static char *wide_to_utf8(const wchar_t *w) {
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

static void write_err(char *buf, size_t len, const char *msg) {
    if (!buf || len == 0) return;
    strncpy_s(buf, len, msg ? msg : "unknown error", _TRUNCATE);
}

typedef struct strbuf {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} strbuf;

static void sb_init(strbuf *sb, size_t initial) {
    sb->cap = initial > 64 ? initial : 64;
    sb->data = (char *)malloc(sb->cap);
    sb->len = 0;
    sb->oom = (sb->data == NULL);
    if (sb->data) sb->data[0] = '\0';
}

static void sb_reserve(strbuf *sb, size_t extra) {
    if (sb->oom) return;
    if (sb->len + extra + 1 <= sb->cap) return;
    size_t ncap = sb->cap * 2;
    while (ncap < sb->len + extra + 1) ncap *= 2;
    char *nd = (char *)realloc(sb->data, ncap);
    if (!nd) { sb->oom = 1; return; }
    sb->data = nd;
    sb->cap = ncap;
}

static void sb_append(strbuf *sb, const char *s) {
    if (!s || sb->oom) return;
    size_t slen = strlen(s);
    sb_reserve(sb, slen);
    if (sb->oom) return;
    memcpy(sb->data + sb->len, s, slen + 1);
    sb->len += slen;
}

static void sb_append_json_str(strbuf *sb, const char *s) {
    sb_append(sb, "\"");
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            switch (*p) {
                case '\"': sb_append(sb, "\\\""); break;
                case '\\': sb_append(sb, "\\\\"); break;
                case '\b': sb_append(sb, "\\b"); break;
                case '\f': sb_append(sb, "\\f"); break;
                case '\n': sb_append(sb, "\\n"); break;
                case '\r': sb_append(sb, "\\r"); break;
                case '\t': sb_append(sb, "\\t"); break;
                default:
                    if (*p < 0x20) {
                        char esc[8];
                        snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)*p);
                        sb_append(sb, esc);
                    } else {
                        sb_reserve(sb, 1);
                        if (!sb->oom) {
                            sb->data[sb->len++] = (char)*p;
                            sb->data[sb->len] = '\0';
                        }
                    }
                    break;
            }
        }
    }
    sb_append(sb, "\"");
}

void oc_win_free(void *ptr) {
    if (ptr) free(ptr);
}

/* ---------- Restricted DACL builder ---------- */

static PSECURITY_DESCRIPTOR build_restricted_sd(int system_only) {
    PSECURITY_DESCRIPTOR sd = NULL;
    if (system_only) {
        /* SYSTEM + Administrators full control; protected (no inheritance from parent) */
        const wchar_t *sddl = L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)";
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, NULL)) {
            return NULL;
        }
        return sd;
    }

    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        return NULL;
    }
    DWORD needed = 0;
    GetTokenInformation(tok, TokenUser, NULL, 0, &needed);
    TOKEN_USER *tu = (TOKEN_USER *)calloc(1, needed);
    if (!tu || !GetTokenInformation(tok, TokenUser, tu, needed, &needed)) {
        free(tu);
        CloseHandle(tok);
        return NULL;
    }
    CloseHandle(tok);

    LPWSTR user_sid_str = NULL;
    if (!ConvertSidToStringSidW(tu->User.Sid, &user_sid_str)) {
        free(tu);
        return NULL;
    }
    free(tu);

    wchar_t sddl[512];
    int n = _snwprintf_s(sddl, _countof(sddl), _TRUNCATE,
                         L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GA;;;%s)",
                         user_sid_str);
    LocalFree(user_sid_str);
    if (n <= 0) return NULL;

    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, NULL)) {
        return NULL;
    }
    return sd;
}

/* ---------- Known folders & directories ---------- */

static int get_known_folder_utf8(REFKNOWNFOLDERID id, char *buf, size_t buf_len) {
    if (!buf || buf_len == 0) return OC_WIN_ERR_INVALID;
    PWSTR wpath = NULL;
    HRESULT hr = SHGetKnownFolderPath(id, KF_FLAG_CREATE, NULL, &wpath);
    if (FAILED(hr) || !wpath) {
        if (wpath) CoTaskMemFree(wpath);
        return OC_WIN_ERR_OS;
    }
    char *u8 = wide_to_utf8(wpath);
    CoTaskMemFree(wpath);
    if (!u8) return OC_WIN_ERR_OS;
    size_t l = strlen(u8);
    if (l + 1 > buf_len) {
        free(u8);
        return OC_WIN_ERR_TOO_LARGE;
    }
    memcpy(buf, u8, l + 1);
    free(u8);
    return OC_WIN_OK;
}

int oc_win_get_local_appdata_dir(char *buf, size_t buf_len) {
    return get_known_folder_utf8(&FOLDERID_LocalAppData, buf, buf_len);
}

int oc_win_get_program_data_dir(char *buf, size_t buf_len) {
    return get_known_folder_utf8(&FOLDERID_ProgramData, buf, buf_len);
}

int oc_win_get_installed_dir(char *buf, size_t buf_len) {
    if (!buf || buf_len == 0) return OC_WIN_ERR_INVALID;
    buf[0] = '\0';
    HKEY key = NULL;
    LSTATUS st = RegOpenKeyExW(
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\TunvireoVPN",
        0,
        KEY_QUERY_VALUE | KEY_WOW64_64KEY,
        &key
    );
    if (st != ERROR_SUCCESS) {
        return (st == ERROR_FILE_NOT_FOUND) ? OC_WIN_ERR_NOT_FOUND : OC_WIN_ERR_ACCESS;
    }

    DWORD type = 0, bytes = 0;
    st = RegQueryValueExW(key, L"InstallDir", NULL, &type, NULL, &bytes);
    if (st != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ) || bytes < sizeof(wchar_t)) {
        RegCloseKey(key);
        return (st == ERROR_FILE_NOT_FOUND) ? OC_WIN_ERR_NOT_FOUND : OC_WIN_ERR_IO;
    }
    size_t wcount = (bytes / sizeof(wchar_t)) + 2;
    wchar_t *wval = (wchar_t *)calloc(wcount, sizeof(wchar_t));
    if (!wval) {
        RegCloseKey(key);
        return OC_WIN_ERR_OS;
    }
    DWORD read_bytes = (DWORD)((wcount - 1) * sizeof(wchar_t));
    st = RegQueryValueExW(key, L"InstallDir", NULL, &type, (LPBYTE)wval, &read_bytes);
    RegCloseKey(key);
    if (st != ERROR_SUCCESS) {
        free(wval);
        return OC_WIN_ERR_IO;
    }
    wval[wcount - 1] = L'\0';

    DWORD attrs = GetFileAttributesW(wval);
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
        free(wval);
        return OC_WIN_ERR_REPARSE;
    }

    char *u8 = wide_to_utf8(wval);
    free(wval);
    if (!u8) return OC_WIN_ERR_OS;
    size_t len = strlen(u8);
    if (len + 1 > buf_len) {
        free(u8);
        return OC_WIN_ERR_TOO_LARGE;
    }
    memcpy(buf, u8, len + 1);
    free(u8);
    return OC_WIN_OK;
}

int oc_win_ensure_restricted_dir(const char *path_utf8, int system_only) {
    wchar_t *wpath = utf8_to_wide(path_utf8);
    if (!wpath) return OC_WIN_ERR_INVALID;

    PSECURITY_DESCRIPTOR sd = build_restricted_sd(system_only);
    SECURITY_ATTRIBUTES sa;
    ZeroMemory(&sa, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    BOOL ok = CreateDirectoryW(wpath, sd ? &sa : NULL);
    DWORD err = ok ? 0 : GetLastError();
    if (!ok && err == ERROR_ALREADY_EXISTS) {
        DWORD attrs = GetFileAttributesW(wpath);
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            if (sd) LocalFree(sd);
            free(wpath);
            return OC_WIN_ERR_IO;
        }
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) {
            if (sd) LocalFree(sd);
            free(wpath);
            return OC_WIN_ERR_REPARSE;
        }
        if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
            if (sd) LocalFree(sd);
            free(wpath);
            return OC_WIN_ERR_NOT_REGULAR;
        }
        if (sd) {
            PSECURITY_DESCRIPTOR existing_sd = NULL;
            LPWSTR existing_sddl = NULL;
            LPWSTR desired_sddl = NULL;
            BOOL already_matches = FALSE;
            if (GetNamedSecurityInfoW(
                    wpath, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                    NULL, NULL, NULL, NULL, &existing_sd) == ERROR_SUCCESS && existing_sd) {
                if (ConvertSecurityDescriptorToStringSecurityDescriptorW(
                        existing_sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &existing_sddl, NULL) &&
                    ConvertSecurityDescriptorToStringSecurityDescriptorW(
                        sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &desired_sddl, NULL) &&
                    existing_sddl && desired_sddl && wcscmp(existing_sddl, desired_sddl) == 0) {
                    already_matches = TRUE;
                }
            }
            if (existing_sddl) LocalFree(existing_sddl);
            if (desired_sddl) LocalFree(desired_sddl);
            if (existing_sd) LocalFree(existing_sd);

            if (!already_matches) {
                PACL dacl = NULL;
                BOOL present = FALSE, defaulted = FALSE;
                if (GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present) {
                    (void)SetNamedSecurityInfoW(
                        wpath, SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                        NULL, NULL, dacl, NULL
                    );
                }
            }
        }
        if (sd) LocalFree(sd);
        free(wpath);
        return OC_WIN_OK;
    }

    if (sd) LocalFree(sd);
    free(wpath);
    if (!ok) {
        return (err == ERROR_ACCESS_DENIED) ? OC_WIN_ERR_ACCESS : OC_WIN_ERR_IO;
    }
    return OC_WIN_OK;
}

int oc_win_is_safe_regular_file(const char *path_utf8) {
    wchar_t *wpath = utf8_to_wide(path_utf8);
    if (!wpath) return 0;
    DWORD attrs = GetFileAttributesW(wpath);
    free(wpath);
    if (attrs == INVALID_FILE_ATTRIBUTES) return 0;
    if (attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE)) return 0;
    return 1;
}

/* ---------- LockFileEx & Atomic ReplaceFileW ---------- */

int oc_win_lock_open_and_acquire(const char *lock_path_utf8, int exclusive, int non_blocking, oc_win_lock_handle *out_handle) {
    if (!lock_path_utf8 || !out_handle) return OC_WIN_ERR_INVALID;
    *out_handle = NULL;
    wchar_t *wpath = utf8_to_wide(lock_path_utf8);
    if (!wpath) return OC_WIN_ERR_INVALID;

    HANDLE h = CreateFileW(
        wpath,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL
    );
    free(wpath);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        return (err == ERROR_ACCESS_DENIED) ? OC_WIN_ERR_ACCESS : OC_WIN_ERR_IO;
    }

    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        CloseHandle(h);
        return OC_WIN_ERR_REPARSE;
    }

    DWORD flags = 0;
    if (exclusive) flags |= LOCKFILE_EXCLUSIVE_LOCK;
    if (non_blocking) flags |= LOCKFILE_FAIL_IMMEDIATELY;

    OVERLAPPED ov;
    ZeroMemory(&ov, sizeof(ov));
    if (!LockFileEx(h, flags, 0, 1, 0, &ov)) {
        DWORD err = GetLastError();
        CloseHandle(h);
        if (err == ERROR_LOCK_VIOLATION) return OC_WIN_ERR_BUSY;
        return OC_WIN_ERR_IO;
    }

    *out_handle = (oc_win_lock_handle)h;
    return OC_WIN_OK;
}

void oc_win_lock_release_and_close(oc_win_lock_handle handle) {
    if (!handle) return;
    HANDLE h = (HANDLE)handle;
    OVERLAPPED ov;
    ZeroMemory(&ov, sizeof(ov));
    (void)UnlockFileEx(h, 0, 1, 0, &ov);
    CloseHandle(h);
}

static int read_handle_bounded(HANDLE h, size_t max_bytes, uint8_t **out_buf, size_t *out_len) {
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h, &info)) return OC_WIN_ERR_IO;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) return OC_WIN_ERR_REPARSE;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) return OC_WIN_ERR_NOT_REGULAR;

    DWORD ftype = GetFileType(h);
    if (ftype != FILE_TYPE_DISK) return OC_WIN_ERR_NOT_REGULAR;

    LARGE_INTEGER fsize;
    if (!GetFileSizeEx(h, &fsize)) return OC_WIN_ERR_IO;
    if (fsize.QuadPart < 0 || (uint64_t)fsize.QuadPart > (uint64_t)max_bytes) {
        return OC_WIN_ERR_TOO_LARGE;
    }

    size_t expected = (size_t)fsize.QuadPart;
    uint8_t *buf = (uint8_t *)malloc(expected > 0 ? expected : 1);
    if (!buf) return OC_WIN_ERR_OS;

    size_t total = 0;
    while (total < expected) {
        DWORD to_read = (DWORD)((expected - total > 65536) ? 65536 : (expected - total));
        DWORD got = 0;
        if (!ReadFile(h, buf + total, to_read, &got, NULL)) {
            free(buf);
            return OC_WIN_ERR_IO;
        }
        if (got == 0) break;
        total += got;
    }

    /* Check if file grew past max_bytes during read */
    uint8_t probe = 0;
    DWORD extra = 0;
    if (ReadFile(h, &probe, 1, &extra, NULL) && extra > 0) {
        if (total + 1 > max_bytes) {
            free(buf);
            return OC_WIN_ERR_TOO_LARGE;
        }
    }

    *out_buf = buf;
    *out_len = total;
    return OC_WIN_OK;
}

int oc_win_read_file_bounded(const char *path_utf8, size_t max_bytes, uint8_t **out_buf, size_t *out_len) {
    if (!path_utf8 || !out_buf || !out_len) return OC_WIN_ERR_INVALID;
    *out_buf = NULL;
    *out_len = 0;
    wchar_t *wpath = utf8_to_wide(path_utf8);
    if (!wpath) return OC_WIN_ERR_INVALID;

    HANDLE h = CreateFileW(
        wpath,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL
    );
    free(wpath);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return OC_WIN_ERR_NOT_FOUND;
        if (err == ERROR_ACCESS_DENIED) return OC_WIN_ERR_ACCESS;
        return OC_WIN_ERR_IO;
    }

    int rc = read_handle_bounded(h, max_bytes, out_buf, out_len);
    CloseHandle(h);
    return rc;
}

int oc_win_read_cert_file(const char *path_utf8, size_t max_bytes, uint8_t **out_buf, size_t *out_len, char *err_buf, size_t err_len) {
    if (!path_utf8 || !out_buf || !out_len) {
        write_err(err_buf, err_len, "Invalid arguments");
        return OC_WIN_ERR_INVALID;
    }
    *out_buf = NULL;
    *out_len = 0;
    if (path_utf8[0] == '\0') {
        write_err(err_buf, err_len, "Certificate path is empty");
        return OC_WIN_ERR_INVALID;
    }
    wchar_t *wpath = utf8_to_wide(path_utf8);
    if (!wpath) {
        write_err(err_buf, err_len, "Invalid UTF-8 certificate path");
        return OC_WIN_ERR_INVALID;
    }

    HANDLE h = CreateFileW(
        wpath,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL
    );
    free(wpath);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            write_err(err_buf, err_len, "Certificate file not found");
            return OC_WIN_ERR_NOT_FOUND;
        }
        if (err == ERROR_ACCESS_DENIED) {
            write_err(err_buf, err_len, "Access denied opening certificate file");
            return OC_WIN_ERR_ACCESS;
        }
        write_err(err_buf, err_len, "Failed to open certificate file");
        return OC_WIN_ERR_IO;
    }

    int rc = read_handle_bounded(h, max_bytes, out_buf, out_len);
    CloseHandle(h);
    if (rc == OC_WIN_ERR_REPARSE) {
        write_err(err_buf, err_len, "Reparse points/symlinks are forbidden for certificate files");
    } else if (rc == OC_WIN_ERR_NOT_REGULAR) {
        write_err(err_buf, err_len, "Certificate must be a regular disk file");
    } else if (rc == OC_WIN_ERR_TOO_LARGE) {
        write_err(err_buf, err_len, "Certificate file exceeds maximum allowed size (512 KiB)");
    } else if (rc == OC_WIN_OK && *out_len == 0) {
        free(*out_buf);
        *out_buf = NULL;
        write_err(err_buf, err_len, "Certificate file is empty");
        return OC_WIN_ERR_INVALID;
    } else if (rc != OC_WIN_OK) {
        write_err(err_buf, err_len, "Failed to read certificate file");
    }
    return rc;
}

static volatile LONG64 g_atomic_write_seq = 0;
static volatile LONG g_fault_lock = 0;
static char g_fault_stage[32] = {0};
static uint32_t g_fault_win32_error = 0;

static void set_io_detail(oc_win_io_error_detail *detail, const char *stage, DWORD err) {
    if (!detail) return;
    detail->win32_error = (uint32_t)err;
    detail->stage[0] = '\0';
    if (stage) {
        strncpy_s(detail->stage, sizeof(detail->stage), stage, _TRUNCATE);
    }
}

void oc_win_test_set_atomic_write_fault(const char *stage_utf8, uint32_t win32_error) {
    while (InterlockedCompareExchange(&g_fault_lock, 1, 0) != 0) {
        YieldProcessor();
    }
    if (stage_utf8 && stage_utf8[0] != '\0') {
        strncpy_s(g_fault_stage, sizeof(g_fault_stage), stage_utf8, _TRUNCATE);
        g_fault_win32_error = win32_error;
    } else {
        g_fault_stage[0] = '\0';
        g_fault_win32_error = 0;
    }
    InterlockedExchange(&g_fault_lock, 0);
}

static int consume_fault_if_stage(const char *stage, DWORD *out_err) {
    int matched = 0;
    while (InterlockedCompareExchange(&g_fault_lock, 1, 0) != 0) {
        YieldProcessor();
    }
    if (g_fault_stage[0] != '\0' && strcmp(g_fault_stage, stage) == 0) {
        if (out_err) *out_err = (DWORD)(g_fault_win32_error ? g_fault_win32_error : ERROR_WRITE_FAULT);
        g_fault_stage[0] = '\0';
        g_fault_win32_error = 0;
        matched = 1;
    }
    InterlockedExchange(&g_fault_lock, 0);
    return matched;
}

int oc_win_write_file_atomic_ex(const char *path_utf8, const uint8_t *data, size_t len, int system_only, oc_win_io_error_detail *out_detail) {
    if (out_detail) {
        out_detail->win32_error = 0;
        out_detail->stage[0] = '\0';
    }
    if (!path_utf8 || (!data && len > 0)) {
        set_io_detail(out_detail, "invalid_args", ERROR_INVALID_PARAMETER);
        return OC_WIN_ERR_INVALID;
    }
    wchar_t *wtarget = utf8_to_wide(path_utf8);
    if (!wtarget) {
        set_io_detail(out_detail, "encode_path", ERROR_INVALID_PARAMETER);
        return OC_WIN_ERR_INVALID;
    }

    DWORD target_attrs = GetFileAttributesW(wtarget);
    if (target_attrs != INVALID_FILE_ATTRIBUTES && (target_attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
        set_io_detail(out_detail, "check_target", ERROR_CANT_ACCESS_FILE);
        free(wtarget);
        return OC_WIN_ERR_REPARSE;
    }

    size_t wtmp_cap = wcslen(wtarget) + 96;
    wchar_t *wtmp = (wchar_t *)calloc(wtmp_cap, sizeof(wchar_t));
    if (!wtmp) {
        set_io_detail(out_detail, "alloc_tmp", ERROR_OUTOFMEMORY);
        free(wtarget);
        return OC_WIN_ERR_OS;
    }
    DWORD pid = GetCurrentProcessId();
    DWORD tid = GetCurrentThreadId();
    LONG64 seq = InterlockedIncrement64(&g_atomic_write_seq);
    LARGE_INTEGER qpc;
    QueryPerformanceCounter(&qpc);
    if (_snwprintf_s(wtmp, wtmp_cap, _TRUNCATE, L"%s.tmp.%lu.%lu.%llu.%llu",
                     wtarget, (unsigned long)pid, (unsigned long)tid,
                     (unsigned long long)seq, (unsigned long long)qpc.QuadPart) <= 0) {
        set_io_detail(out_detail, "format_tmp", ERROR_FILENAME_EXCED_RANGE);
        free(wtmp);
        free(wtarget);
        return OC_WIN_ERR_TOO_LARGE;
    }

    DWORD injected_err = 0;
    if (consume_fault_if_stage("create_tmp", &injected_err)) {
        set_io_detail(out_detail, "create_tmp", injected_err);
        free(wtmp);
        free(wtarget);
        return OC_WIN_ERR_IO;
    }

    PSECURITY_DESCRIPTOR sd = build_restricted_sd(system_only);
    SECURITY_ATTRIBUTES sa;
    ZeroMemory(&sa, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    HANDLE h = CreateFileW(
        wtmp,
        GENERIC_WRITE | DELETE,
        FILE_SHARE_DELETE,
        sd ? &sa : NULL,
        CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL
    );
    DWORD last_err = (h == INVALID_HANDLE_VALUE) ? GetLastError() : 0;
    if (sd) LocalFree(sd);
    if (h == INVALID_HANDLE_VALUE) {
        set_io_detail(out_detail, "create_tmp", last_err);
        free(wtmp);
        free(wtarget);
        return OC_WIN_ERR_IO;
    }

    if (consume_fault_if_stage("write", &injected_err)) {
        CloseHandle(h);
        DeleteFileW(wtmp);
        set_io_detail(out_detail, "write", injected_err);
        free(wtmp);
        free(wtarget);
        return OC_WIN_ERR_IO;
    }

    size_t written_total = 0;
    while (written_total < len) {
        DWORD chunk = (DWORD)((len - written_total > 65536) ? 65536 : (len - written_total));
        DWORD written = 0;
        if (!WriteFile(h, data + written_total, chunk, &written, NULL) || written == 0) {
            last_err = GetLastError();
            CloseHandle(h);
            DeleteFileW(wtmp);
            set_io_detail(out_detail, "write", last_err);
            free(wtmp);
            free(wtarget);
            return OC_WIN_ERR_IO;
        }
        written_total += written;
    }

    if (consume_fault_if_stage("flush", &injected_err)) {
        CloseHandle(h);
        DeleteFileW(wtmp);
        set_io_detail(out_detail, "flush", injected_err);
        free(wtmp);
        free(wtarget);
        return OC_WIN_ERR_IO;
    }

    if (!FlushFileBuffers(h)) {
        last_err = GetLastError();
        CloseHandle(h);
        DeleteFileW(wtmp);
        set_io_detail(out_detail, "flush", last_err);
        free(wtmp);
        free(wtarget);
        return OC_WIN_ERR_IO;
    }

    if (consume_fault_if_stage("replace", &injected_err)) {
        FILE_DISPOSITION_INFO disp = { TRUE };
        (void)SetFileInformationByHandle(h, FileDispositionInfo, &disp, sizeof(disp));
        CloseHandle(h);
        DeleteFileW(wtmp);
        set_io_detail(out_detail, "replace", injected_err);
        free(wtmp);
        free(wtarget);
        return OC_WIN_ERR_IO;
    }

    size_t target_wlen = wcslen(wtarget);
    size_t rename_size = sizeof(FILE_RENAME_INFO) + (target_wlen + 1) * sizeof(wchar_t);
    FILE_RENAME_INFO *rename_info = (FILE_RENAME_INFO *)calloc(1, rename_size);
    if (!rename_info) {
        FILE_DISPOSITION_INFO disp = { TRUE };
        (void)SetFileInformationByHandle(h, FileDispositionInfo, &disp, sizeof(disp));
        CloseHandle(h);
        DeleteFileW(wtmp);
        set_io_detail(out_detail, "replace", ERROR_OUTOFMEMORY);
        free(wtmp);
        free(wtarget);
        return OC_WIN_ERR_IO;
    }
    rename_info->Flags = FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS;
    rename_info->RootDirectory = NULL;
    rename_info->FileNameLength = (DWORD)(target_wlen * sizeof(wchar_t));
    memcpy(rename_info->FileName, wtarget, (target_wlen + 1) * sizeof(wchar_t));

    BOOL renamed = SetFileInformationByHandle(h, FileRenameInfoEx, rename_info, (DWORD)rename_size);
    DWORD rename_err = renamed ? 0 : GetLastError();
    free(rename_info);

    if (renamed) {
        if (!CloseHandle(h)) {
            last_err = GetLastError();
            set_io_detail(out_detail, "close", last_err);
            free(wtmp);
            free(wtarget);
            return OC_WIN_ERR_IO;
        }
        free(wtmp);
        free(wtarget);
        return OC_WIN_OK;
    }

    if (rename_err == ERROR_INVALID_FUNCTION || rename_err == ERROR_NOT_SUPPORTED || rename_err == ERROR_INVALID_PARAMETER) {
        if (!CloseHandle(h)) {
            last_err = GetLastError();
            DeleteFileW(wtmp);
            set_io_detail(out_detail, "close", last_err);
            free(wtmp);
            free(wtarget);
            return OC_WIN_ERR_IO;
        }
        if (!MoveFileExW(wtmp, wtarget, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            last_err = GetLastError();
            DeleteFileW(wtmp);
            set_io_detail(out_detail, "replace", last_err);
            free(wtmp);
            free(wtarget);
            return OC_WIN_ERR_IO;
        }
        free(wtmp);
        free(wtarget);
        return OC_WIN_OK;
    }

    FILE_DISPOSITION_INFO disp = { TRUE };
    (void)SetFileInformationByHandle(h, FileDispositionInfo, &disp, sizeof(disp));
    CloseHandle(h);
    DeleteFileW(wtmp);
    set_io_detail(out_detail, "replace", rename_err);
    free(wtmp);
    free(wtarget);
    return OC_WIN_ERR_IO;
}

int oc_win_write_file_atomic(const char *path_utf8, const uint8_t *data, size_t len, int system_only) {
    return oc_win_write_file_atomic_ex(path_utf8, data, len, system_only, NULL);
}

/* ---------- Process identity ---------- */

uint32_t oc_win_get_current_pid(void) {
    return (uint32_t)GetCurrentProcessId();
}

int oc_win_get_process_start_token(uint32_t pid, char *buf, size_t buf_len) {
    if (pid == 0 || !buf || buf_len == 0) return OC_WIN_ERR_INVALID;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
    if (!h) return OC_WIN_ERR_NOT_FOUND;
    FILETIME create_ft, exit_ft, kernel_ft, user_ft;
    BOOL ok = GetProcessTimes(h, &create_ft, &exit_ft, &kernel_ft, &user_ft);
    CloseHandle(h);
    if (!ok) return OC_WIN_ERR_OS;
    ULARGE_INTEGER uli;
    uli.LowPart = create_ft.dwLowDateTime;
    uli.HighPart = create_ft.dwHighDateTime;
    int n = snprintf(buf, buf_len, "%llu", (unsigned long long)uli.QuadPart);
    return (n > 0 && (size_t)n < buf_len) ? OC_WIN_OK : OC_WIN_ERR_TOO_LARGE;
}

int oc_win_get_boot_session_token(char *buf, size_t buf_len) {
    if (!buf || buf_len == 0) return OC_WIN_ERR_INVALID;
    FILETIME now_ft;
    GetSystemTimeAsFileTime(&now_ft);
    ULARGE_INTEGER now_uli;
    now_uli.LowPart = now_ft.dwLowDateTime;
    now_uli.HighPart = now_ft.dwHighDateTime;
    ULONGLONG uptime_100ns = GetTickCount64() * 10000ULL;
    ULONGLONG boot_100ns = (now_uli.QuadPart > uptime_100ns) ? (now_uli.QuadPart - uptime_100ns) : 0;
    /* Round to seconds to avoid jitter between calls */
    ULONGLONG boot_sec = boot_100ns / 10000000ULL;
    int n = snprintf(buf, buf_len, "win-boot-%llu", (unsigned long long)boot_sec);
    return (n > 0 && (size_t)n < buf_len) ? OC_WIN_OK : OC_WIN_ERR_TOO_LARGE;
}

/* ---------- User SID & Logon LUID ---------- */

static int extract_token_sid_and_logon(HANDLE tok, char *sid_buf, size_t sid_len, uint64_t *out_logon_luid) {
    DWORD needed = 0;
    GetTokenInformation(tok, TokenUser, NULL, 0, &needed);
    TOKEN_USER *tu = (TOKEN_USER *)calloc(1, needed);
    if (!tu || !GetTokenInformation(tok, TokenUser, tu, needed, &needed)) {
        free(tu);
        return OC_WIN_ERR_OS;
    }
    LPWSTR wsid = NULL;
    if (!ConvertSidToStringSidW(tu->User.Sid, &wsid)) {
        free(tu);
        return OC_WIN_ERR_OS;
    }
    free(tu);
    char *u8 = wide_to_utf8(wsid);
    LocalFree(wsid);
    if (!u8) return OC_WIN_ERR_OS;
    if (strlen(u8) + 1 > sid_len) {
        free(u8);
        return OC_WIN_ERR_TOO_LARGE;
    }
    strcpy_s(sid_buf, sid_len, u8);
    free(u8);

    if (out_logon_luid) {
        TOKEN_STATISTICS stats;
        DWORD st_len = sizeof(stats);
        if (GetTokenInformation(tok, TokenStatistics, &stats, sizeof(stats), &st_len)) {
            *out_logon_luid = ((uint64_t)(uint32_t)stats.AuthenticationId.HighPart << 32) |
                              (uint64_t)stats.AuthenticationId.LowPart;
        } else {
            *out_logon_luid = 0;
        }
    }
    return OC_WIN_OK;
}

int oc_win_get_current_user_sid(char *sid_buf, size_t sid_len, uint64_t *out_logon_luid) {
    if (!sid_buf || sid_len == 0) return OC_WIN_ERR_INVALID;
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return OC_WIN_ERR_OS;
    int rc = extract_token_sid_and_logon(tok, sid_buf, sid_len, out_logon_luid);
    CloseHandle(tok);
    return rc;
}

/* ---------- Windows Credential Manager ---------- */

int oc_win_cred_write(const char *target_utf8, const char *username_utf8, const uint8_t *secret, size_t secret_len) {
    if (!target_utf8 || (!secret && secret_len > 0)) return OC_WIN_ERR_INVALID;
    if (secret_len > CRED_MAX_CREDENTIAL_BLOB_SIZE) return OC_WIN_ERR_TOO_LARGE;
    wchar_t *wtarget = utf8_to_wide(target_utf8);
    wchar_t *wuser = username_utf8 ? utf8_to_wide(username_utf8) : NULL;
    if (!wtarget) { free(wuser); return OC_WIN_ERR_INVALID; }

    CREDENTIALW cred;
    ZeroMemory(&cred, sizeof(cred));
    cred.Type = CRED_TYPE_GENERIC;
    cred.TargetName = wtarget;
    cred.UserName = wuser;
    cred.CredentialBlobSize = (DWORD)secret_len;
    cred.CredentialBlob = (LPBYTE)secret;
    cred.Persist = CRED_PERSIST_LOCAL_MACHINE;

    BOOL ok = CredWriteW(&cred, 0);
    DWORD err = ok ? 0 : GetLastError();
    free(wtarget);
    free(wuser);
    if (!ok) {
        return (err == ERROR_ACCESS_DENIED) ? OC_WIN_ERR_ACCESS : OC_WIN_ERR_OS;
    }
    return OC_WIN_OK;
}

int oc_win_cred_read(const char *target_utf8, uint8_t **out_secret, size_t *out_len) {
    if (!target_utf8 || !out_secret || !out_len) return OC_WIN_ERR_INVALID;
    *out_secret = NULL;
    *out_len = 0;
    wchar_t *wtarget = utf8_to_wide(target_utf8);
    if (!wtarget) return OC_WIN_ERR_INVALID;

    PCREDENTIALW pcred = NULL;
    BOOL ok = CredReadW(wtarget, CRED_TYPE_GENERIC, 0, &pcred);
    DWORD err = ok ? 0 : GetLastError();
    free(wtarget);
    if (!ok) {
        if (err == ERROR_NOT_FOUND) return OC_WIN_ERR_NOT_FOUND;
        return (err == ERROR_ACCESS_DENIED) ? OC_WIN_ERR_ACCESS : OC_WIN_ERR_OS;
    }
    size_t len = (size_t)pcred->CredentialBlobSize;
    uint8_t *buf = (uint8_t *)malloc(len > 0 ? len : 1);
    if (!buf) {
        CredFree(pcred);
        return OC_WIN_ERR_OS;
    }
    if (len > 0 && pcred->CredentialBlob) {
        memcpy(buf, pcred->CredentialBlob, len);
    }
    CredFree(pcred);
    *out_secret = buf;
    *out_len = len;
    return OC_WIN_OK;
}

int oc_win_cred_delete(const char *target_utf8) {
    if (!target_utf8) return OC_WIN_ERR_INVALID;
    wchar_t *wtarget = utf8_to_wide(target_utf8);
    if (!wtarget) return OC_WIN_ERR_INVALID;
    BOOL ok = CredDeleteW(wtarget, CRED_TYPE_GENERIC, 0);
    DWORD err = ok ? 0 : GetLastError();
    free(wtarget);
    if (!ok && err != ERROR_NOT_FOUND) {
        return (err == ERROR_ACCESS_DENIED) ? OC_WIN_ERR_ACCESS : OC_WIN_ERR_OS;
    }
    return OC_WIN_OK;
}

int oc_win_cred_exists(const char *target_utf8) {
    uint8_t *tmp = NULL;
    size_t len = 0;
    int rc = oc_win_cred_read(target_utf8, &tmp, &len);
    if (tmp) {
        SecureZeroMemory(tmp, len);
        free(tmp);
    }
    if (rc == OC_WIN_OK) return 1;
    if (rc == OC_WIN_ERR_NOT_FOUND) return 0;
    return rc;
}

int oc_win_cred_list_prefix(const char *prefix_utf8, char **out_json_utf8) {
    if (!prefix_utf8 || !out_json_utf8) return OC_WIN_ERR_INVALID;
    *out_json_utf8 = NULL;
    size_t plen = strlen(prefix_utf8);
    char *filter_u8 = (char *)malloc(plen + 2);
    if (!filter_u8) return OC_WIN_ERR_OS;
    memcpy(filter_u8, prefix_utf8, plen);
    filter_u8[plen] = '*';
    filter_u8[plen + 1] = '\0';
    wchar_t *wfilter = utf8_to_wide(filter_u8);
    free(filter_u8);
    if (!wfilter) return OC_WIN_ERR_OS;

    DWORD count = 0;
    PCREDENTIALW *creds = NULL;
    BOOL ok = CredEnumerateW(wfilter, 0, &count, &creds);
    DWORD err = ok ? 0 : GetLastError();
    free(wfilter);

    strbuf sb;
    sb_init(&sb, 128);
    sb_append(&sb, "[");
    if (ok && creds) {
        for (DWORD i = 0; i < count; i++) {
            if (!creds[i] || !creds[i]->TargetName) continue;
            char *t = wide_to_utf8(creds[i]->TargetName);
            if (!t) continue;
            if (i > 0) sb_append(&sb, ",");
            sb_append_json_str(&sb, t);
            free(t);
        }
        CredFree(creds);
    } else if (err != ERROR_NOT_FOUND && err != 0) {
        free(sb.data);
        return OC_WIN_ERR_OS;
    }
    sb_append(&sb, "]");
    if (sb.oom) {
        free(sb.data);
        return OC_WIN_ERR_OS;
    }
    *out_json_utf8 = sb.data;
    return OC_WIN_OK;
}

/* ---------- Autostart (HKCU Run) ---------- */

int oc_win_autostart_is_enabled(const char *value_name_utf8) {
    wchar_t *wname = utf8_to_wide(value_name_utf8);
    if (!wname) return 0;
    HKEY key = NULL;
    LSTATUS st = RegOpenKeyExW(
        HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        0, KEY_QUERY_VALUE, &key
    );
    if (st != ERROR_SUCCESS) { free(wname); return 0; }
    DWORD type = 0, size = 0;
    st = RegQueryValueExW(key, wname, NULL, &type, NULL, &size);
    RegCloseKey(key);
    free(wname);
    return (st == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ) && size > 2) ? 1 : 0;
}

int oc_win_autostart_read_command(const char *value_name_utf8, char *out_buf, size_t out_len) {
    if (!value_name_utf8 || !out_buf || out_len == 0) return OC_WIN_ERR_INVALID;
    out_buf[0] = '\0';
    wchar_t *wname = utf8_to_wide(value_name_utf8);
    if (!wname) return OC_WIN_ERR_INVALID;
    HKEY key = NULL;
    LSTATUS st = RegOpenKeyExW(
        HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        0, KEY_QUERY_VALUE, &key
    );
    if (st != ERROR_SUCCESS) {
        free(wname);
        return (st == ERROR_FILE_NOT_FOUND) ? OC_WIN_ERR_NOT_FOUND : OC_WIN_ERR_ACCESS;
    }
    DWORD type = 0, bytes = 0;
    st = RegQueryValueExW(key, wname, NULL, &type, NULL, &bytes);
    if (st != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ) || bytes < sizeof(wchar_t)) {
        RegCloseKey(key);
        free(wname);
        return (st == ERROR_FILE_NOT_FOUND) ? OC_WIN_ERR_NOT_FOUND : OC_WIN_ERR_IO;
    }
    size_t wcount = (bytes / sizeof(wchar_t)) + 2;
    wchar_t *wval = (wchar_t *)calloc(wcount, sizeof(wchar_t));
    if (!wval) {
        RegCloseKey(key);
        free(wname);
        return OC_WIN_ERR_OS;
    }
    DWORD read_bytes = (DWORD)((wcount - 1) * sizeof(wchar_t));
    st = RegQueryValueExW(key, wname, NULL, &type, (LPBYTE)wval, &read_bytes);
    RegCloseKey(key);
    free(wname);
    if (st != ERROR_SUCCESS) {
        free(wval);
        return OC_WIN_ERR_IO;
    }
    wval[wcount - 1] = L'\0';
    int n = WideCharToMultiByte(CP_UTF8, 0, wval, -1, out_buf, (int)out_len, NULL, NULL);
    free(wval);
    return (n > 0) ? OC_WIN_OK : OC_WIN_ERR_IO;
}

int oc_win_autostart_set(const char *value_name_utf8, const char *command_utf8, int enabled) {
    wchar_t *wname = utf8_to_wide(value_name_utf8);
    if (!wname) return OC_WIN_ERR_INVALID;
    HKEY key = NULL;
    LSTATUS st = RegCreateKeyExW(
        HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        0, NULL, REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, NULL, &key, NULL
    );
    if (st != ERROR_SUCCESS) { free(wname); return OC_WIN_ERR_ACCESS; }
    if (enabled) {
        wchar_t *wcmd = utf8_to_wide(command_utf8);
        if (!wcmd) { RegCloseKey(key); free(wname); return OC_WIN_ERR_INVALID; }
        DWORD bytes = (DWORD)((wcslen(wcmd) + 1) * sizeof(wchar_t));
        st = RegSetValueExW(key, wname, 0, REG_SZ, (const BYTE *)wcmd, bytes);
        free(wcmd);
    } else {
        st = RegDeleteValueW(key, wname);
        if (st == ERROR_FILE_NOT_FOUND) st = ERROR_SUCCESS;
    }
    RegCloseKey(key);
    free(wname);
    return (st == ERROR_SUCCESS) ? OC_WIN_OK : OC_WIN_ERR_OS;
}

/* ---------- DLL Search Path Hardening ---------- */

int oc_win_harden_dll_search_path(void) {
    if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)) {
        return OC_WIN_ERR_OS;
    }
    return OC_WIN_OK;
}

/* ---------- Single Instance Mutex ---------- */

int oc_win_single_instance_acquire(const char *name_utf8, oc_win_mutex_handle *out_handle, int *out_already_exists) {
    if (!name_utf8 || !out_handle || !out_already_exists) return OC_WIN_ERR_INVALID;
    *out_handle = NULL;
    *out_already_exists = 0;
    wchar_t *wname = utf8_to_wide(name_utf8);
    if (!wname) return OC_WIN_ERR_INVALID;
    HANDLE m = CreateMutexW(NULL, FALSE, wname);
    DWORD err = GetLastError();
    free(wname);
    if (!m) return OC_WIN_ERR_OS;
    *out_handle = (oc_win_mutex_handle)m;
    *out_already_exists = (err == ERROR_ALREADY_EXISTS) ? 1 : 0;
    return OC_WIN_OK;
}

void oc_win_single_instance_release(oc_win_mutex_handle handle) {
    if (handle) CloseHandle((HANDLE)handle);
}

#endif /* _WIN32 */
