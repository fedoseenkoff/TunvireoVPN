#ifndef LINUX_SECRET_SHIM_H
#define LINUX_SECRET_SHIM_H

#ifdef __cplusplus
extern "C" {
#endif

#define OC_SECRET_OK            0
#define OC_SECRET_NOT_FOUND     1
#define OC_SECRET_ACCESS_DENIED 2
#define OC_SECRET_CANCELLED     3
#define OC_SECRET_ERROR        -1

int oc_secret_store(const char *service, const char *account, const char *secret, int *out_err_code);
int oc_secret_lookup(const char *service, const char *account, char **out_secret, int *out_err_code);
int oc_secret_clear(const char *service, const char *account, int *out_err_code);
void oc_secret_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* LINUX_SECRET_SHIM_H */
