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
#include <wincrypt.h>
#include <ncrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "oc_windows_platform.h"

typedef struct cs_strbuf {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} cs_strbuf;

static void csb_init(cs_strbuf *sb, size_t initial) {
    sb->cap = initial > 128 ? initial : 128;
    sb->data = (char *)malloc(sb->cap);
    sb->len = 0;
    sb->oom = (sb->data == NULL);
    if (sb->data) sb->data[0] = '\0';
}

static void csb_reserve(cs_strbuf *sb, size_t extra) {
    if (sb->oom) return;
    if (sb->len + extra + 1 <= sb->cap) return;
    size_t ncap = sb->cap * 2;
    while (ncap < sb->len + extra + 1) ncap *= 2;
    char *nd = (char *)realloc(sb->data, ncap);
    if (!nd) { sb->oom = 1; return; }
    sb->data = nd;
    sb->cap = ncap;
}

static void csb_add(cs_strbuf *sb, const char *s) {
    if (!s || sb->oom) return;
    size_t slen = strlen(s);
    csb_reserve(sb, slen);
    if (sb->oom) return;
    memcpy(sb->data + sb->len, s, slen + 1);
    sb->len += slen;
}

static void csb_add_json_str(cs_strbuf *sb, const char *s) {
    csb_add(sb, "\"");
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            switch (*p) {
                case '\"': csb_add(sb, "\\\""); break;
                case '\\': csb_add(sb, "\\\\"); break;
                case '\b': csb_add(sb, "\\b"); break;
                case '\f': csb_add(sb, "\\f"); break;
                case '\n': csb_add(sb, "\\n"); break;
                case '\r': csb_add(sb, "\\r"); break;
                case '\t': csb_add(sb, "\\t"); break;
                default:
                    if (*p < 0x20) {
                        char esc[8];
                        snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)*p);
                        csb_add(sb, esc);
                    } else {
                        csb_reserve(sb, 1);
                        if (!sb->oom) {
                            sb->data[sb->len++] = (char)*p;
                            sb->data[sb->len] = '\0';
                        }
                    }
                    break;
            }
        }
    }
    csb_add(sb, "\"");
}

static char *cs_wide_to_utf8(const wchar_t *w) {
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

static double filetime_to_unix_sec(const FILETIME *ft) {
    ULARGE_INTEGER uli;
    uli.LowPart = ft->dwLowDateTime;
    uli.HighPart = ft->dwHighDateTime;
    const unsigned long long epoch_diff = 116444736000000000ULL;
    if (uli.QuadPart < epoch_diff) return 0.0;
    return (double)(uli.QuadPart - epoch_diff) / 10000000.0;
}

static int cert_has_client_auth_eku(PCCERT_CONTEXT cert) {
    DWORD size = 0;
    if (!CertGetEnhancedKeyUsage(cert, 0, NULL, &size)) {
        DWORD err = GetLastError();
        if (err == CRYPT_E_NOT_FOUND) return 1; /* unrestricted */
        return 0;
    }
    if (size == 0) return 1;
    CERT_ENHKEY_USAGE *eku = (CERT_ENHKEY_USAGE *)calloc(1, size);
    if (!eku) return 0;
    int ok = 0;
    if (CertGetEnhancedKeyUsage(cert, 0, eku, &size)) {
        if (eku->cUsageIdentifier == 0) {
            DWORD err = GetLastError();
            ok = (err == CRYPT_E_NOT_FOUND) ? 1 : 0;
        } else {
            for (DWORD i = 0; i < eku->cUsageIdentifier; i++) {
                if (eku->rgpszUsageIdentifier[i] &&
                    strcmp(eku->rgpszUsageIdentifier[i], szOID_PKIX_KP_CLIENT_AUTH) == 0) {
                    ok = 1;
                    break;
                }
            }
        }
    }
    free(eku);
    return ok;
}

static int cert_has_digital_sig_usage(PCCERT_CONTEXT cert) {
    BYTE usage = 0;
    if (!CertGetIntendedKeyUsage(X509_ASN_ENCODING, cert->pCertInfo, &usage, 1)) {
        /* Missing KeyUsage extension permits signing unless restricted otherwise. */
        return 1;
    }
    return (usage & CERT_DIGITAL_SIGNATURE_KEY_USAGE) ? 1 : 0;
}

static int cert_has_usable_algorithm(PCCERT_CONTEXT cert) {
    const char *oid = cert->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId;
    if (!oid) return 0;
    return (strcmp(oid, szOID_RSA_RSA) == 0 || strcmp(oid, szOID_ECC_PUBLIC_KEY) == 0) ? 1 : 0;
}

static void check_private_key(PCCERT_CONTEXT cert, int *out_has_key, int *out_needs_interaction) {
    *out_has_key = 0;
    *out_needs_interaction = 0;

    DWORD key_info_size = 0;
    if (!CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, NULL, &key_info_size)) {
        return;
    }
    *out_has_key = 1;

    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE key_handle = 0;
    DWORD key_spec = 0;
    BOOL caller_free = FALSE;
    BOOL ok = CryptAcquireCertificatePrivateKey(
        cert,
        CRYPT_ACQUIRE_SILENT_FLAG | CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG,
        NULL,
        &key_handle,
        &key_spec,
        &caller_free
    );
    if (!ok) {
        DWORD err = GetLastError();
        if (err == NTE_SILENT_CONTEXT) {
            *out_needs_interaction = 1;
        } else {
            *out_has_key = 0;
        }
        return;
    }
    if (caller_free && key_handle) {
        if (key_spec == CERT_NCRYPT_KEY_SPEC) {
            NCryptFreeObject((NCRYPT_HANDLE)key_handle);
        } else {
            CryptReleaseContext((HCRYPTPROV)key_handle, 0);
        }
    }
}

static void enumerate_store(cs_strbuf *sb, int *first, DWORD store_flag, const char *scope_name) {
    HCERTSTORE store = CertOpenStore(
        CERT_STORE_PROV_SYSTEM,
        0,
        (HCRYPTPROV_LEGACY)NULL,
        store_flag | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG,
        L"MY"
    );
    if (!store) return;

    PCCERT_CONTEXT cert = NULL;
    while ((cert = CertEnumCertificatesInStore(store, cert)) != NULL) {
        BYTE key_id[64] = {0};
        DWORD key_id_len = sizeof(key_id);
        if (!CertGetCertificateContextProperty(cert, CERT_KEY_IDENTIFIER_PROP_ID, key_id, &key_id_len) ||
            key_id_len < 4 || key_id_len > sizeof(key_id)) {
            continue;
        }
        char id_hex[129];
        for (DWORD i = 0; i < key_id_len; i++) {
            snprintf(id_hex + (i * 2), 3, "%02x", key_id[i]);
        }
        id_hex[key_id_len * 2] = '\0';

        char uri[192];
        snprintf(uri, sizeof(uri), "system:win:id=%s;type=cert", id_hex);

        wchar_t wsubj[512] = {0};
        wchar_t wiss[512] = {0};
        CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, wsubj, _countof(wsubj));
        CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG, NULL, wiss, _countof(wiss));
        char *subj = cs_wide_to_utf8(wsubj);
        char *iss = cs_wide_to_utf8(wiss);

        char serial_hex[128] = {0};
        DWORD slen = cert->pCertInfo->SerialNumber.cbData;
        const BYTE *sbytes = cert->pCertInfo->SerialNumber.pbData;
        size_t pos = 0;
        for (DWORD i = slen; i > 0 && pos + 3 < sizeof(serial_hex); i--) {
            snprintf(serial_hex + pos, 3, "%02x", sbytes[i - 1]);
            pos += 2;
        }

        double nb = filetime_to_unix_sec(&cert->pCertInfo->NotBefore);
        double na = filetime_to_unix_sec(&cert->pCertInfo->NotAfter);
        int has_key = 0;
        int needs_ui = 0;
        check_private_key(cert, &has_key, &needs_ui);
        int has_eku = cert_has_client_auth_eku(cert);
        int has_ku = cert_has_digital_sig_usage(cert);
        int usable_alg = cert_has_usable_algorithm(cert);

        char num[64];
        if (!*first) csb_add(sb, ",");
        *first = 0;
        csb_add(sb, "{\"uri\":");
        csb_add_json_str(sb, uri);
        csb_add(sb, ",\"subjectName\":");
        csb_add_json_str(sb, subj ? subj : "");
        csb_add(sb, ",\"issuerName\":");
        csb_add_json_str(sb, iss ? iss : "");
        csb_add(sb, ",\"serialHex\":");
        csb_add_json_str(sb, serial_hex);
        csb_add(sb, ",\"notBefore\":");
        snprintf(num, sizeof(num), "%.0f", nb);
        csb_add(sb, num);
        csb_add(sb, ",\"notAfter\":");
        snprintf(num, sizeof(num), "%.0f", na);
        csb_add(sb, num);
        csb_add(sb, ",\"hasPrivateKey\":");
        csb_add(sb, has_key ? "true" : "false");
        csb_add(sb, ",\"hasClientAuthEKU\":");
        csb_add(sb, has_eku ? "true" : "false");
        csb_add(sb, ",\"hasDigitalSignatureUsage\":");
        csb_add(sb, has_ku ? "true" : "false");
        csb_add(sb, ",\"isKeyUsableAlgorithm\":");
        csb_add(sb, usable_alg ? "true" : "false");
        csb_add(sb, ",\"storeScope\":");
        csb_add_json_str(sb, scope_name);
        csb_add(sb, ",\"requiresUserInteraction\":");
        csb_add(sb, needs_ui ? "true" : "false");
        csb_add(sb, "}");

        free(subj);
        free(iss);
    }

    CertCloseStore(store, 0);
}

int oc_win_cert_store_enumerate_json(int include_local_machine, char **out_json_utf8) {
    if (!out_json_utf8) return OC_WIN_ERR_INVALID;
    *out_json_utf8 = NULL;

    cs_strbuf sb;
    csb_init(&sb, 512);
    csb_add(&sb, "[");
    int first = 1;
    enumerate_store(&sb, &first, CERT_SYSTEM_STORE_CURRENT_USER, "currentUser");
    if (include_local_machine) {
        enumerate_store(&sb, &first, CERT_SYSTEM_STORE_LOCAL_MACHINE, "localMachine");
    }
    csb_add(&sb, "]");

    if (sb.oom) {
        free(sb.data);
        return OC_WIN_ERR_OS;
    }
    *out_json_utf8 = sb.data;
    return OC_WIN_OK;
}

#endif /* _WIN32 */
