#include "linux_tray.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#define WATCHER "org.kde.StatusNotifierWatcher"
#define PATH "/StatusNotifierWatcher"
static GMainLoop *loop;
static int show_count, disconnect_count, quit_count, appeared;
static gboolean timeout(gpointer data);
static void check_reply(GVariant *reply) { assert(reply != NULL); g_variant_unref(reply); }
static GVariant *property(GDBusConnection *bus,const char *sender,const char *path,const char *iface,const char *name,GError **error,void *data) {
    (void)bus;(void)sender;(void)path;(void)iface;(void)name;(void)error;(void)data;
    return g_variant_new_boolean(TRUE);
}
static void method(GDBusConnection *bus,const char *sender,const char *path,const char *iface,const char *name,GVariant *params,GDBusMethodInvocation *inv,void *data) {
    (void)sender;(void)path;(void)iface;(void)name;(void)data;
    const char *service; g_variant_get(params,"(&s)",&service);
    GVariant *reply = g_dbus_connection_call_sync(bus,service,"/StatusNotifierItem","org.freedesktop.DBus.Properties","GetAll",g_variant_new("(s)","org.kde.StatusNotifierItem"),G_VARIANT_TYPE("(a{sv})"),0,2000,NULL,NULL);
    assert(reply);
    GVariant *dictionary = g_variant_get_child_value(reply, 0);
    GVariant *pixmaps = g_variant_lookup_value(dictionary, "IconPixmap", G_VARIANT_TYPE("a(iiay)"));
    assert(pixmaps && g_variant_n_children(pixmaps) > 0);
    GVariant *pixmap = g_variant_get_child_value(pixmaps, 0);
    gint width, height; GVariant *bytes;
    g_variant_get(pixmap, "(ii@ay)", &width, &height, &bytes);
    assert(width > 0 && height > 0 && g_variant_n_children(bytes) == (gsize)(width * height * 4));
    g_variant_unref(bytes); g_variant_unref(pixmap); g_variant_unref(pixmaps);
    g_variant_unref(dictionary); g_variant_unref(reply);
    reply = g_dbus_connection_call_sync(bus,service,"/MenuBar","com.canonical.dbusmenu","GetLayout",g_variant_new("(ii@as)",0,-1,g_variant_new_strv(NULL,0)),G_VARIANT_TYPE("(u(ia{sv}av))"),0,2000,NULL,NULL);
    assert(reply); char *printed=g_variant_print(reply,TRUE); assert(strstr(printed,"Show Tunvireo VPN")); assert(strstr(printed,"Disconnect")); assert(strstr(printed,"Quit")); g_free(printed); g_variant_unref(reply);
    for(int id=1; id<=3; ++id) check_reply(g_dbus_connection_call_sync(bus,service,"/MenuBar","com.canonical.dbusmenu","Event",g_variant_new("(isvu)",id,"clicked",g_variant_new_int32(0),0u),NULL,0,2000,NULL,NULL));
    g_dbus_method_invocation_return_value(inv,NULL);
    g_timeout_add(1000, timeout, NULL);
}
static gboolean timeout(gpointer data){(void)data;g_main_loop_quit(loop);return G_SOURCE_REMOVE;}
static void show(void *ctx){(void)ctx;show_count++;}
static void disconnect(void *ctx){(void)ctx;disconnect_count++;}
static void quit(void *ctx){(void)ctx;quit_count++;}
static void availability(void *ctx,gboolean ready){(void)ctx;if(ready)appeared=1;else if(appeared)g_main_loop_quit(loop);}
int main(int argc,char **argv){
    GDBusConnection *bus=g_bus_get_sync(G_BUS_TYPE_SESSION,NULL,NULL);assert(bus);
    loop=g_main_loop_new(NULL,FALSE);
    if(argc>1 && !strcmp(argv[1],"watcher")){
        const char *xml="<node><interface name='" WATCHER "'><property name='IsStatusNotifierHostRegistered' type='b' access='read'/><method name='RegisterStatusNotifierItem'><arg type='s' direction='in'/></method></interface></node>";
        GDBusNodeInfo *info=g_dbus_node_info_new_for_xml(xml,NULL);
        static const GDBusInterfaceVTable vt={.method_call=method,.get_property=property};
        assert(g_dbus_connection_register_object(bus,PATH,info->interfaces[0],&vt,NULL,NULL,NULL));
        check_reply(g_dbus_connection_call_sync(bus,"org.freedesktop.DBus","/org/freedesktop/DBus","org.freedesktop.DBus","RequestName",g_variant_new("(su)",WATCHER,0u),NULL,0,2000,NULL,NULL));
        g_dbus_node_info_unref(info); g_timeout_add(10000,timeout,NULL);g_main_loop_run(loop);
    }else{
        oc_linux_tray *tray=oc_linux_tray_new(bus,argc>1 ? argv[1] : NULL,NULL,show,disconnect,quit,availability);assert(tray);
        oc_linux_tray_set_connected(tray,TRUE);
        g_timeout_add(12000,timeout,NULL);g_main_loop_run(loop);
        assert(appeared && !oc_linux_tray_available(tray)); assert(show_count==1 && disconnect_count==1 && quit_count==1);
        oc_linux_tray_free(tray);puts("SNI registration, menu, actions and watcher loss OK");
    }
    g_main_loop_unref(loop);g_object_unref(bus);return 0;
}
