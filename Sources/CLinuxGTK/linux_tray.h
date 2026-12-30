#ifndef OC_LINUX_TRAY_H
#define OC_LINUX_TRAY_H

#include <gio/gio.h>

typedef struct oc_linux_tray oc_linux_tray;
typedef void (*oc_tray_action)(void *);
typedef void (*oc_tray_availability)(void *, gboolean);

oc_linux_tray *oc_linux_tray_new(GDBusConnection *bus, const char *icon_path, void *ctx,
    oc_tray_action show, oc_tray_action disconnect, oc_tray_action quit,
    oc_tray_availability availability);
void oc_linux_tray_free(oc_linux_tray *tray);
gboolean oc_linux_tray_available(oc_linux_tray *tray);
void oc_linux_tray_set_labels(oc_linux_tray *tray, const char *show, const char *disconnect, const char *quit);
void oc_linux_tray_set_connected(oc_linux_tray *tray, gboolean connected);

#endif
