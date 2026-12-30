#include "linux_secret_shim.h"

#include <glib.h>
#include <libsecret/secret.h>
#include <string.h>

static const SecretSchema g_oc_schema = {
    "com.fedoseenkoff.TunvireoVPN.Secret",
    SECRET_SCHEMA_NONE,
    {
        { "service", SECRET_SCHEMA_ATTRIBUTE_STRING },
        { "account", SECRET_SCHEMA_ATTRIBUTE_STRING },
        { NULL, 0 }
    }
};

static int map_glib_error(GError *err, int *out_code) {
    if (out_code) *out_code = err ? err->code : -1;
    if (!err) return OC_SECRET_ERROR;
    if (err->domain == SECRET_ERROR) {
        if (err->code == SECRET_ERROR_IS_LOCKED) return OC_SECRET_ACCESS_DENIED;
        if (err->code == SECRET_ERROR_NO_SUCH_OBJECT) return OC_SECRET_NOT_FOUND;
    }
    if (err->domain == G_IO_ERROR && err->code == G_IO_ERROR_CANCELLED) {
        return OC_SECRET_CANCELLED;
    }
    return OC_SECRET_ERROR;
}

int oc_secret_store(const char *service, const char *account, const char *secret, int *out_err_code) {
    if (!service || !account || !secret) return OC_SECRET_ERROR;
    GError *err = NULL;
    gboolean ok = secret_password_store_sync(
        &g_oc_schema,
        SECRET_COLLECTION_DEFAULT,
        "Tunvireo VPN Secret",
        secret,
        NULL,
        &err,
        "service", service,
        "account", account,
        NULL
    );
    if (!ok) {
        int rc = map_glib_error(err, out_err_code);
        if (err) g_error_free(err);
        return rc;
    }
    return OC_SECRET_OK;
}

int oc_secret_lookup(const char *service, const char *account, char **out_secret, int *out_err_code) {
    if (!service || !account || !out_secret) return OC_SECRET_ERROR;
    *out_secret = NULL;
    GError *err = NULL;
    gchar *val = secret_password_lookup_sync(
        &g_oc_schema,
        NULL,
        &err,
        "service", service,
        "account", account,
        NULL
    );
    if (err != NULL) {
        int rc = map_glib_error(err, out_err_code);
        g_error_free(err);
        return rc;
    }
    if (val == NULL) {
        return OC_SECRET_NOT_FOUND;
    }
    *out_secret = val;
    return OC_SECRET_OK;
}

int oc_secret_clear(const char *service, const char *account, int *out_err_code) {
    if (!service || !account) return OC_SECRET_ERROR;
    GError *err = NULL;
    (void)secret_password_clear_sync(
        &g_oc_schema,
        NULL,
        &err,
        "service", service,
        "account", account,
        NULL
    );
    if (err != NULL) {
        int rc = map_glib_error(err, out_err_code);
        g_error_free(err);
        return rc;
    }
    return OC_SECRET_OK;
}

void oc_secret_free(char *ptr) {
    if (ptr != NULL) {
        secret_password_free(ptr);
    }
}
