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
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "oc_windows_platform.h"

static wchar_t *net_utf8_to_wide(const char *s) {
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

static char *net_wide_to_utf8(const wchar_t *w) {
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

typedef struct net_sb {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} net_sb;

static void nsb_init(net_sb *sb, size_t cap) {
    sb->cap = cap > 128 ? cap : 128;
    sb->data = (char *)malloc(sb->cap);
    sb->len = 0;
    sb->oom = (sb->data == NULL);
    if (sb->data) sb->data[0] = '\0';
}

static void nsb_reserve(net_sb *sb, size_t extra) {
    if (sb->oom || sb->len + extra + 1 <= sb->cap) return;
    size_t ncap = sb->cap * 2;
    while (ncap < sb->len + extra + 1) ncap *= 2;
    char *nd = (char *)realloc(sb->data, ncap);
    if (!nd) { sb->oom = 1; return; }
    sb->data = nd;
    sb->cap = ncap;
}

static void nsb_add(net_sb *sb, const char *s) {
    if (!s || sb->oom) return;
    size_t l = strlen(s);
    nsb_reserve(sb, l);
    if (sb->oom) return;
    memcpy(sb->data + sb->len, s, l + 1);
    sb->len += l;
}

static void nsb_add_json_str(net_sb *sb, const char *s) {
    nsb_add(sb, "\"");
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            switch (*p) {
                case '\"': nsb_add(sb, "\\\""); break;
                case '\\': nsb_add(sb, "\\\\"); break;
                case '\n': nsb_add(sb, "\\n"); break;
                case '\r': nsb_add(sb, "\\r"); break;
                case '\t': nsb_add(sb, "\\t"); break;
                default:
                    if (*p < 0x20) {
                        char esc[8];
                        snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)*p);
                        nsb_add(sb, esc);
                    } else {
                        nsb_reserve(sb, 1);
                        if (!sb->oom) {
                            sb->data[sb->len++] = (char)*p;
                            sb->data[sb->len] = '\0';
                        }
                    }
                    break;
            }
        }
    }
    nsb_add(sb, "\"");
}

static int parse_sockaddr_inet(const char *ip_utf8, SOCKADDR_INET *out) {
    if (!ip_utf8 || !out) return OC_WIN_ERR_INVALID;
    ZeroMemory(out, sizeof(*out));
    if (strchr(ip_utf8, ':')) {
        if (inet_pton(AF_INET6, ip_utf8, &out->Ipv6.sin6_addr) != 1) return OC_WIN_ERR_INVALID;
        out->Ipv6.sin6_family = AF_INET6;
        return OC_WIN_OK;
    }
    if (inet_pton(AF_INET, ip_utf8, &out->Ipv4.sin_addr) != 1) return OC_WIN_ERR_INVALID;
    out->Ipv4.sin_family = AF_INET;
    return OC_WIN_OK;
}

static int format_sockaddr_inet(const SOCKADDR_INET *addr, char *buf, size_t len) {
    if (!addr || !buf || len == 0) return 0;
    if (addr->si_family == AF_INET) {
        return inet_ntop(AF_INET, (void *)&addr->Ipv4.sin_addr, buf, (socklen_t)len) != NULL;
    }
    if (addr->si_family == AF_INET6) {
        return inet_ntop(AF_INET6, (void *)&addr->Ipv6.sin6_addr, buf, (socklen_t)len) != NULL;
    }
    return 0;
}

static int format_sockaddr(const struct sockaddr *sa, char *buf, size_t len) {
    if (!sa || !buf || len == 0) return 0;
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)sa;
        return inet_ntop(AF_INET, (void *)&s4->sin_addr, buf, (socklen_t)len) != NULL;
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)sa;
        return inet_ntop(AF_INET6, (void *)&s6->sin6_addr, buf, (socklen_t)len) != NULL;
    }
    return 0;
}

static int guid_from_utf8(const char *guid_utf8, GUID *out) {
    wchar_t *wg = net_utf8_to_wide(guid_utf8);
    if (!wg) return OC_WIN_ERR_INVALID;
    /* Accept with or without braces */
    wchar_t braced[64];
    if (wg[0] == L'{') {
        wcsncpy_s(braced, _countof(braced), wg, _TRUNCATE);
    } else {
        _snwprintf_s(braced, _countof(braced), _TRUNCATE, L"{%s}", wg);
    }
    free(wg);
    HRESULT hr = CLSIDFromString(braced, out);
    return SUCCEEDED(hr) ? OC_WIN_OK : OC_WIN_ERR_INVALID;
}

int oc_win_net_list_adapters_json(char **out_json_utf8) {
    if (!out_json_utf8) return OC_WIN_ERR_INVALID;
    *out_json_utf8 = NULL;

    ULONG flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_ANYCAST;
    ULONG size = 32768;
    IP_ADAPTER_ADDRESSES *addrs = NULL;
    ULONG rc = ERROR_BUFFER_OVERFLOW;
    for (int i = 0; i < 4 && rc == ERROR_BUFFER_OVERFLOW; i++) {
        free(addrs);
        addrs = (IP_ADAPTER_ADDRESSES *)malloc(size);
        if (!addrs) return OC_WIN_ERR_OS;
        rc = GetAdaptersAddresses(AF_UNSPEC, flags, NULL, addrs, &size);
    }
    if (rc != NO_ERROR || !addrs) {
        free(addrs);
        return OC_WIN_ERR_OS;
    }

    net_sb sb;
    nsb_init(&sb, 4096);
    nsb_add(&sb, "[");
    int first = 1;
    for (IP_ADAPTER_ADDRESSES *a = addrs; a; a = a->Next) {
        if (!first) nsb_add(&sb, ",");
        first = 0;
        char *fname = net_wide_to_utf8(a->FriendlyName ? a->FriendlyName : L"");
        char num[128];
        nsb_add(&sb, "{\"guid\":");
        nsb_add_json_str(&sb, a->AdapterName ? a->AdapterName : "");
        nsb_add(&sb, ",\"luid\":");
        snprintf(num, sizeof(num), "%llu", (unsigned long long)a->Luid.Value);
        nsb_add(&sb, num);
        nsb_add(&sb, ",\"ifIndex\":");
        snprintf(num, sizeof(num), "%lu", (unsigned long)a->IfIndex);
        nsb_add(&sb, num);
        nsb_add(&sb, ",\"mtu\":");
        snprintf(num, sizeof(num), "%lu", (unsigned long)a->Mtu);
        nsb_add(&sb, num);
        nsb_add(&sb, ",\"up\":");
        nsb_add(&sb, (a->OperStatus == IfOperStatusUp) ? "true" : "false");
        nsb_add(&sb, ",\"friendlyName\":");
        nsb_add_json_str(&sb, fname ? fname : "");
        free(fname);

        nsb_add(&sb, ",\"ipv4\":[");
        int f4 = 1;
        for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u; u = u->Next) {
            if (u->Address.lpSockaddr && u->Address.lpSockaddr->sa_family == AF_INET) {
                char ip[64];
                if (format_sockaddr(u->Address.lpSockaddr, ip, sizeof(ip))) {
                    if (!f4) nsb_add(&sb, ",");
                    f4 = 0;
                    nsb_add_json_str(&sb, ip);
                }
            }
        }
        nsb_add(&sb, "],\"ipv6\":[");
        int f6 = 1;
        for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u; u = u->Next) {
            if (u->Address.lpSockaddr && u->Address.lpSockaddr->sa_family == AF_INET6) {
                char ip[96];
                if (format_sockaddr(u->Address.lpSockaddr, ip, sizeof(ip))) {
                    if (!f6) nsb_add(&sb, ",");
                    f6 = 0;
                    nsb_add_json_str(&sb, ip);
                }
            }
        }
        nsb_add(&sb, "]}");
    }
    nsb_add(&sb, "]");
    free(addrs);
    if (sb.oom) { free(sb.data); return OC_WIN_ERR_OS; }
    *out_json_utf8 = sb.data;
    return OC_WIN_OK;
}

int oc_win_net_list_routes_json(char **out_json_utf8) {
    if (!out_json_utf8) return OC_WIN_ERR_INVALID;
    *out_json_utf8 = NULL;

    MIB_IPFORWARD_TABLE2 *table = NULL;
    DWORD rc = GetIpForwardTable2(AF_UNSPEC, &table);
    if (rc != NO_ERROR || !table) return OC_WIN_ERR_OS;

    MIB_IPINTERFACE_TABLE *if_table = NULL;
    if (GetIpInterfaceTable(AF_UNSPEC, &if_table) != NO_ERROR) {
        if_table = NULL;
    }

    ULONG addr_flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG addr_size = 32768;
    IP_ADAPTER_ADDRESSES *addrs = NULL;
    ULONG addr_rc = ERROR_BUFFER_OVERFLOW;
    for (int i = 0; i < 4 && addr_rc == ERROR_BUFFER_OVERFLOW; i++) {
        free(addrs);
        addrs = (IP_ADAPTER_ADDRESSES *)malloc(addr_size);
        if (!addrs) break;
        addr_rc = GetAdaptersAddresses(AF_UNSPEC, addr_flags, NULL, addrs, &addr_size);
    }
    if (addr_rc != NO_ERROR) {
        free(addrs);
        addrs = NULL;
    }

    net_sb sb;
    nsb_init(&sb, 4096);
    nsb_add(&sb, "[");
    int first = 1;
    for (ULONG i = 0; i < table->NumEntries; i++) {
        MIB_IPFORWARD_ROW2 *row = &table->Table[i];
        char pfx[96] = {0}, nh[96] = {0};
        if (!format_sockaddr_inet(&row->DestinationPrefix.Prefix, pfx, sizeof(pfx))) continue;

        /* Skip routes belonging to adapters that are currently not operational (Up). */
        if (addrs) {
            int found_adapter = 0;
            int is_up = 0;
            for (IP_ADAPTER_ADDRESSES *a = addrs; a; a = a->Next) {
                if (a->Luid.Value == row->InterfaceLuid.Value) {
                    found_adapter = 1;
                    is_up = (a->OperStatus == IfOperStatusUp);
                    break;
                }
            }
            if (found_adapter && !is_up) continue;
        }

        /* Compute Windows effective metric = InterfaceMetric + RouteMetric. */
        uint64_t eff_metric = (uint64_t)row->Metric;
        if (if_table) {
            ADDRESS_FAMILY fam = row->DestinationPrefix.Prefix.si_family;
            for (ULONG j = 0; j < if_table->NumEntries; j++) {
                const MIB_IPINTERFACE_ROW *ifr = &if_table->Table[j];
                if (ifr->InterfaceLuid.Value == row->InterfaceLuid.Value && ifr->Family == fam) {
                    eff_metric += (uint64_t)ifr->Metric;
                    break;
                }
            }
        }
        if (eff_metric > 0xFFFFFFFFULL) eff_metric = 0xFFFFFFFFULL;

        (void)format_sockaddr_inet(&row->NextHop, nh, sizeof(nh));

        GUID guid;
        char guid_str[64] = {0};
        if (ConvertInterfaceLuidToGuid(&row->InterfaceLuid, &guid) == NO_ERROR) {
            snprintf(guid_str, sizeof(guid_str), "{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
                     guid.Data1, guid.Data2, guid.Data3,
                     guid.Data4[0], guid.Data4[1], guid.Data4[2], guid.Data4[3],
                     guid.Data4[4], guid.Data4[5], guid.Data4[6], guid.Data4[7]);
        }

        if (!first) nsb_add(&sb, ",");
        first = 0;
        char num[128];
        nsb_add(&sb, "{\"guid\":");
        nsb_add_json_str(&sb, guid_str);
        nsb_add(&sb, ",\"luid\":");
        snprintf(num, sizeof(num), "%llu", (unsigned long long)row->InterfaceLuid.Value);
        nsb_add(&sb, num);
        nsb_add(&sb, ",\"ifIndex\":");
        snprintf(num, sizeof(num), "%lu", (unsigned long)row->InterfaceIndex);
        nsb_add(&sb, num);
        nsb_add(&sb, ",\"family\":");
        nsb_add_json_str(&sb, (row->DestinationPrefix.Prefix.si_family == AF_INET6) ? "ipv6" : "ipv4");
        nsb_add(&sb, ",\"prefix\":");
        nsb_add_json_str(&sb, pfx);
        nsb_add(&sb, ",\"prefixLength\":");
        snprintf(num, sizeof(num), "%u", (unsigned)row->DestinationPrefix.PrefixLength);
        nsb_add(&sb, num);
        nsb_add(&sb, ",\"nextHop\":");
        nsb_add_json_str(&sb, nh);
        nsb_add(&sb, ",\"metric\":");
        snprintf(num, sizeof(num), "%lu", (unsigned long)eff_metric);
        nsb_add(&sb, num);
        nsb_add(&sb, "}");
    }
    nsb_add(&sb, "]");
    if (addrs) free(addrs);
    if (if_table) FreeMibTable(if_table);
    FreeMibTable(table);
    if (sb.oom) { free(sb.data); return OC_WIN_ERR_OS; }
    *out_json_utf8 = sb.data;
    return OC_WIN_OK;
}

int oc_win_net_list_dns_json(char **out_json_utf8) {
    if (!out_json_utf8) return OC_WIN_ERR_INVALID;
    *out_json_utf8 = NULL;

    ULONG flags = GAA_FLAG_INCLUDE_PREFIX;
    ULONG size = 32768;
    IP_ADAPTER_ADDRESSES *addrs = NULL;
    ULONG rc = ERROR_BUFFER_OVERFLOW;
    for (int i = 0; i < 4 && rc == ERROR_BUFFER_OVERFLOW; i++) {
        free(addrs);
        addrs = (IP_ADAPTER_ADDRESSES *)malloc(size);
        if (!addrs) return OC_WIN_ERR_OS;
        rc = GetAdaptersAddresses(AF_UNSPEC, flags, NULL, addrs, &size);
    }
    if (rc != NO_ERROR || !addrs) {
        free(addrs);
        return OC_WIN_ERR_OS;
    }

    net_sb sb;
    nsb_init(&sb, 2048);
    nsb_add(&sb, "[");
    int first = 1;
    for (IP_ADAPTER_ADDRESSES *a = addrs; a; a = a->Next) {
        if (!first) nsb_add(&sb, ",");
        first = 0;
        char *suffix = net_wide_to_utf8(a->DnsSuffix ? a->DnsSuffix : L"");
        char num[64];
        nsb_add(&sb, "{\"guid\":");
        nsb_add_json_str(&sb, a->AdapterName ? a->AdapterName : "");
        nsb_add(&sb, ",\"luid\":");
        snprintf(num, sizeof(num), "%llu", (unsigned long long)a->Luid.Value);
        nsb_add(&sb, num);
        nsb_add(&sb, ",\"ifIndex\":");
        snprintf(num, sizeof(num), "%lu", (unsigned long)a->IfIndex);
        nsb_add(&sb, num);
        nsb_add(&sb, ",\"dnsSuffix\":");
        nsb_add_json_str(&sb, suffix ? suffix : "");
        free(suffix);
        nsb_add(&sb, ",\"nameservers\":[");
        int fs = 1;
        for (IP_ADAPTER_DNS_SERVER_ADDRESS *d = a->FirstDnsServerAddress; d; d = d->Next) {
            char ip[96];
            if (d->Address.lpSockaddr && format_sockaddr(d->Address.lpSockaddr, ip, sizeof(ip))) {
                if (!fs) nsb_add(&sb, ",");
                fs = 0;
                nsb_add_json_str(&sb, ip);
            }
        }
        nsb_add(&sb, "]}");
    }
    nsb_add(&sb, "]");
    free(addrs);
    if (sb.oom) { free(sb.data); return OC_WIN_ERR_OS; }
    *out_json_utf8 = sb.data;
    return OC_WIN_OK;
}

int oc_win_net_best_route_json(const char *dest_ip_utf8, char **out_json_utf8) {
    if (!dest_ip_utf8 || !out_json_utf8) return OC_WIN_ERR_INVALID;
    *out_json_utf8 = NULL;
    SOCKADDR_INET dest;
    if (parse_sockaddr_inet(dest_ip_utf8, &dest) != OC_WIN_OK) return OC_WIN_ERR_INVALID;

    MIB_IPFORWARD_ROW2 best;
    SOCKADDR_INET best_src;
    ZeroMemory(&best, sizeof(best));
    ZeroMemory(&best_src, sizeof(best_src));
    DWORD rc = GetBestRoute2(NULL, 0, NULL, &dest, 0, &best, &best_src);
    if (rc != NO_ERROR) return OC_WIN_ERR_NOT_FOUND;

    char nh[96] = {0}, pfx[96] = {0};
    (void)format_sockaddr_inet(&best.NextHop, nh, sizeof(nh));
    (void)format_sockaddr_inet(&best.DestinationPrefix.Prefix, pfx, sizeof(pfx));
    GUID guid;
    char guid_str[64] = {0};
    if (ConvertInterfaceLuidToGuid(&best.InterfaceLuid, &guid) == NO_ERROR) {
        snprintf(guid_str, sizeof(guid_str), "{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
                 guid.Data1, guid.Data2, guid.Data3,
                 guid.Data4[0], guid.Data4[1], guid.Data4[2], guid.Data4[3],
                 guid.Data4[4], guid.Data4[5], guid.Data4[6], guid.Data4[7]);
    }

    net_sb sb;
    nsb_init(&sb, 256);
    char num[64];
    nsb_add(&sb, "{\"guid\":");
    nsb_add_json_str(&sb, guid_str);
    nsb_add(&sb, ",\"luid\":");
    snprintf(num, sizeof(num), "%llu", (unsigned long long)best.InterfaceLuid.Value);
    nsb_add(&sb, num);
    nsb_add(&sb, ",\"ifIndex\":");
    snprintf(num, sizeof(num), "%lu", (unsigned long)best.InterfaceIndex);
    nsb_add(&sb, num);
    nsb_add(&sb, ",\"prefix\":");
    nsb_add_json_str(&sb, pfx);
    nsb_add(&sb, ",\"prefixLength\":");
    snprintf(num, sizeof(num), "%u", (unsigned)best.DestinationPrefix.PrefixLength);
    nsb_add(&sb, num);
    nsb_add(&sb, ",\"nextHop\":");
    nsb_add_json_str(&sb, nh);
    nsb_add(&sb, ",\"metric\":");
    snprintf(num, sizeof(num), "%lu", (unsigned long)best.Metric);
    nsb_add(&sb, num);
    nsb_add(&sb, "}");
    if (sb.oom) { free(sb.data); return OC_WIN_ERR_OS; }
    *out_json_utf8 = sb.data;
    return OC_WIN_OK;
}

int oc_win_net_add_address(uint64_t luid, const char *ip_utf8, uint8_t prefix_len) {
    MIB_UNICASTIPADDRESS_ROW row;
    InitializeUnicastIpAddressEntry(&row);
    row.InterfaceLuid.Value = luid;
    if (parse_sockaddr_inet(ip_utf8, &row.Address) != OC_WIN_OK) return OC_WIN_ERR_INVALID;
    row.OnLinkPrefixLength = prefix_len;
    row.DadState = IpDadStatePreferred;
    DWORD rc = CreateUnicastIpAddressEntry(&row);
    if (rc == NO_ERROR || rc == ERROR_OBJECT_ALREADY_EXISTS) return OC_WIN_OK;
    return OC_WIN_ERR_OS;
}

int oc_win_net_set_mtu(uint64_t luid, int family, uint32_t mtu) {
    MIB_IPINTERFACE_ROW row;
    InitializeIpInterfaceEntry(&row);
    row.InterfaceLuid.Value = luid;
    row.Family = (ADDRESS_FAMILY)((family == 6) ? AF_INET6 : AF_INET);
    if (GetIpInterfaceEntry(&row) != NO_ERROR) return OC_WIN_ERR_NOT_FOUND;
    row.NlMtu = mtu;
    row.SitePrefixLength = 0;
    DWORD rc = SetIpInterfaceEntry(&row);
    return (rc == NO_ERROR) ? OC_WIN_OK : OC_WIN_ERR_OS;
}

int oc_win_net_set_route_priority(uint64_t luid, int family) {
    MIB_IPINTERFACE_ROW row;
    InitializeIpInterfaceEntry(&row);
    row.InterfaceLuid.Value = luid;
    row.Family = family == 6 ? AF_INET6 : AF_INET;
    if (GetIpInterfaceEntry(&row) != NO_ERROR) return OC_WIN_ERR_NOT_FOUND;
    if (!row.UseAutomaticMetric && row.Metric == 1) return OC_WIN_OK;
    row.UseAutomaticMetric = FALSE;
    row.Metric = 1;
    row.SitePrefixLength = 0;
    return SetIpInterfaceEntry(&row) == NO_ERROR ? OC_WIN_OK : OC_WIN_ERR_OS;
}

int oc_win_net_add_route(uint64_t luid, const char *prefix_utf8, uint8_t prefix_len, const char *next_hop_utf8, uint32_t metric) {
    MIB_IPFORWARD_ROW2 row;
    InitializeIpForwardEntry(&row);
    row.InterfaceLuid.Value = luid;
    if (parse_sockaddr_inet(prefix_utf8, &row.DestinationPrefix.Prefix) != OC_WIN_OK) return OC_WIN_ERR_INVALID;
    row.DestinationPrefix.PrefixLength = prefix_len;
    if (next_hop_utf8 && next_hop_utf8[0] != '\0') {
        if (parse_sockaddr_inet(next_hop_utf8, &row.NextHop) != OC_WIN_OK) return OC_WIN_ERR_INVALID;
    } else {
        row.NextHop.si_family = row.DestinationPrefix.Prefix.si_family;
    }
    row.Metric = metric;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    DWORD rc = CreateIpForwardEntry2(&row);
    if (rc == NO_ERROR || rc == ERROR_OBJECT_ALREADY_EXISTS) return OC_WIN_OK;
    return OC_WIN_ERR_OS;
}

int oc_win_net_delete_route(uint64_t luid, const char *prefix_utf8, uint8_t prefix_len, const char *next_hop_utf8) {
    MIB_IPFORWARD_ROW2 row;
    InitializeIpForwardEntry(&row);
    row.InterfaceLuid.Value = luid;
    if (parse_sockaddr_inet(prefix_utf8, &row.DestinationPrefix.Prefix) != OC_WIN_OK) return OC_WIN_ERR_INVALID;
    row.DestinationPrefix.PrefixLength = prefix_len;
    if (next_hop_utf8 && next_hop_utf8[0] != '\0') {
        if (parse_sockaddr_inet(next_hop_utf8, &row.NextHop) != OC_WIN_OK) return OC_WIN_ERR_INVALID;
    } else {
        row.NextHop.si_family = row.DestinationPrefix.Prefix.si_family;
    }
    DWORD rc = DeleteIpForwardEntry2(&row);
    if (rc == NO_ERROR || rc == ERROR_NOT_FOUND) return OC_WIN_OK;
    return OC_WIN_ERR_OS;
}

int oc_win_net_set_interface_dns(const char *adapter_guid_utf8, const char *nameservers_csv_utf8, const char *search_list_utf8, int ipv6) {
    GUID guid;
    if (guid_from_utf8(adapter_guid_utf8, &guid) != OC_WIN_OK) return OC_WIN_ERR_INVALID;
    wchar_t *wns = nameservers_csv_utf8 ? net_utf8_to_wide(nameservers_csv_utf8) : NULL;
    wchar_t *wsearch = search_list_utf8 ? net_utf8_to_wide(search_list_utf8) : NULL;

    DNS_INTERFACE_SETTINGS settings;
    ZeroMemory(&settings, sizeof(settings));
    settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
    settings.Flags = DNS_SETTING_NAMESERVER;
    if (ipv6) settings.Flags |= DNS_SETTING_IPV6;
    settings.NameServer = wns;
    if (wsearch) {
        settings.Flags |= DNS_SETTING_SEARCHLIST;
        settings.SearchList = wsearch;
    }
    DWORD rc = SetInterfaceDnsSettings(guid, &settings);
    free(wns);
    free(wsearch);
    return (rc == NO_ERROR) ? OC_WIN_OK : OC_WIN_ERR_OS;
}

int oc_win_net_clear_interface_dns(const char *adapter_guid_utf8, int ipv6) {
    return oc_win_net_set_interface_dns(adapter_guid_utf8, "", "", ipv6);
}

int oc_win_net_get_interface_dns(const char *adapter_guid_utf8, int ipv6, char **out_nameservers_utf8, char **out_search_utf8) {
    if (!out_nameservers_utf8 || !out_search_utf8) return OC_WIN_ERR_INVALID;
    *out_nameservers_utf8 = NULL;
    *out_search_utf8 = NULL;
    GUID guid;
    if (guid_from_utf8(adapter_guid_utf8, &guid) != OC_WIN_OK) return OC_WIN_ERR_INVALID;
    DNS_INTERFACE_SETTINGS settings = {0};
    settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
    settings.Flags = ipv6 ? DNS_SETTING_IPV6 : 0;
    DWORD rc = GetInterfaceDnsSettings(guid, &settings);
    if (rc != NO_ERROR) return OC_WIN_ERR_OS;
    *out_nameservers_utf8 = net_wide_to_utf8(settings.NameServer ? settings.NameServer : L"");
    *out_search_utf8 = net_wide_to_utf8(settings.SearchList ? settings.SearchList : L"");
    FreeInterfaceDnsSettings(&settings);
    if (!*out_nameservers_utf8 || !*out_search_utf8) {
        free(*out_nameservers_utf8);
        free(*out_search_utf8);
        *out_nameservers_utf8 = NULL;
        *out_search_utf8 = NULL;
        return OC_WIN_ERR_OS;
    }
    return OC_WIN_OK;
}

int oc_win_net_get_interface_dns_suffix(const char *adapter_guid_utf8, char **out_suffix_utf8, char **out_search_utf8) {
    if (!out_suffix_utf8 || !out_search_utf8) return OC_WIN_ERR_INVALID;
    *out_suffix_utf8 = NULL;
    *out_search_utf8 = NULL;
    GUID guid;
    if (guid_from_utf8(adapter_guid_utf8, &guid) != OC_WIN_OK) return OC_WIN_ERR_INVALID;
    DNS_INTERFACE_SETTINGS settings = {0};
    settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
    DWORD rc = GetInterfaceDnsSettings(guid, &settings);
    if (rc != NO_ERROR) return OC_WIN_ERR_OS;
    *out_suffix_utf8 = net_wide_to_utf8(settings.Domain ? settings.Domain : L"");
    *out_search_utf8 = net_wide_to_utf8(settings.SearchList ? settings.SearchList : L"");
    FreeInterfaceDnsSettings(&settings);
    if (!*out_suffix_utf8 || !*out_search_utf8) {
        free(*out_suffix_utf8);
        free(*out_search_utf8);
        *out_suffix_utf8 = NULL;
        *out_search_utf8 = NULL;
        return OC_WIN_ERR_OS;
    }
    return OC_WIN_OK;
}

int oc_win_net_set_interface_dns_suffix(const char *adapter_guid_utf8, const char *suffix_utf8, const char *search_utf8) {
    GUID guid;
    if (!suffix_utf8 || !search_utf8 || guid_from_utf8(adapter_guid_utf8, &guid) != OC_WIN_OK) return OC_WIN_ERR_INVALID;
    wchar_t *suffix = net_utf8_to_wide(suffix_utf8);
    wchar_t *search = net_utf8_to_wide(search_utf8);
    if (!suffix || !search) {
        free(suffix);
        free(search);
        return OC_WIN_ERR_INVALID;
    }
    DNS_INTERFACE_SETTINGS settings = {0};
    settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
    settings.Flags = DNS_SETTING_DOMAIN | DNS_SETTING_SEARCHLIST;
    settings.Domain = suffix;
    settings.SearchList = search;
    DWORD rc = SetInterfaceDnsSettings(guid, &settings);
    free(suffix);
    free(search);
    return rc == NO_ERROR ? OC_WIN_OK : OC_WIN_ERR_OS;
}

/* ---------- Network & Power Change Monitor ---------- */

typedef struct win_monitor_ctx {
    oc_win_net_change_fn fn;
    void *user_ctx;
    HANDLE iface_handle;
    HANDLE route_handle;
} win_monitor_ctx;

static VOID NETIOAPI_API_ iface_change_cb(PVOID caller_ctx, PMIB_IPINTERFACE_ROW row, MIB_NOTIFICATION_TYPE ntype) {
    (void)row; (void)ntype;
    win_monitor_ctx *m = (win_monitor_ctx *)caller_ctx;
    if (m && m->fn) m->fn(m->user_ctx, 1);
}

static VOID NETIOAPI_API_ route_change_cb(PVOID caller_ctx, PMIB_IPFORWARD_ROW2 row, MIB_NOTIFICATION_TYPE ntype) {
    (void)row; (void)ntype;
    win_monitor_ctx *m = (win_monitor_ctx *)caller_ctx;
    if (m && m->fn) m->fn(m->user_ctx, 2);
}

int oc_win_monitor_start(oc_win_net_change_fn fn, void *ctx, oc_win_monitor_handle *out_handle) {
    if (!fn || !out_handle) return OC_WIN_ERR_INVALID;
    *out_handle = NULL;
    win_monitor_ctx *m = (win_monitor_ctx *)calloc(1, sizeof(win_monitor_ctx));
    if (!m) return OC_WIN_ERR_OS;
    m->fn = fn;
    m->user_ctx = ctx;

    if (NotifyIpInterfaceChange(AF_UNSPEC, iface_change_cb, m, FALSE, &m->iface_handle) != NO_ERROR) {
        free(m);
        return OC_WIN_ERR_OS;
    }
    if (NotifyRouteChange2(AF_UNSPEC, route_change_cb, m, FALSE, &m->route_handle) != NO_ERROR) {
        CancelMibChangeNotify2(m->iface_handle);
        free(m);
        return OC_WIN_ERR_OS;
    }
    *out_handle = (oc_win_monitor_handle)m;
    return OC_WIN_OK;
}

void oc_win_monitor_stop(oc_win_monitor_handle handle) {
    if (!handle) return;
    win_monitor_ctx *m = (win_monitor_ctx *)handle;
    if (m->route_handle) CancelMibChangeNotify2(m->route_handle);
    if (m->iface_handle) CancelMibChangeNotify2(m->iface_handle);
    free(m);
}

/* ---------- Bounded trusted executable runner ---------- */

static int read_pipe_bounded(HANDLE pipe, char **out_buf, size_t max_bytes) {
    net_sb sb;
    nsb_init(&sb, 512);
    char chunk[4096];
    while (1) {
        DWORD got = 0;
        if (!ReadFile(pipe, chunk, sizeof(chunk), &got, NULL) || got == 0) break;
        if (sb.len + got > max_bytes) {
            size_t take = max_bytes - sb.len;
            if (take > 0) {
                nsb_reserve(&sb, take);
                if (!sb.oom) {
                    memcpy(sb.data + sb.len, chunk, take);
                    sb.len += take;
                    sb.data[sb.len] = '\0';
                }
            }
            break;
        }
        nsb_reserve(&sb, got);
        if (!sb.oom) {
            memcpy(sb.data + sb.len, chunk, got);
            sb.len += got;
            sb.data[sb.len] = '\0';
        }
    }
    if (sb.oom) { free(sb.data); return OC_WIN_ERR_OS; }
    *out_buf = sb.data;
    return OC_WIN_OK;
}

int oc_win_exec_trusted(
    const char *exe_path_utf8,
    const char *args_utf8,
    uint32_t timeout_ms,
    uint32_t *out_exit_code,
    char **out_stdout_utf8,
    char **out_stderr_utf8
) {
    if (!exe_path_utf8) return OC_WIN_ERR_INVALID;
    if (out_exit_code) *out_exit_code = 1;
    if (out_stdout_utf8) *out_stdout_utf8 = NULL;
    if (out_stderr_utf8) *out_stderr_utf8 = NULL;

    wchar_t *wexe = net_utf8_to_wide(exe_path_utf8);
    wchar_t *wargs = args_utf8 ? net_utf8_to_wide(args_utf8) : NULL;
    if (!wexe) { free(wargs); return OC_WIN_ERR_INVALID; }

    size_t cmd_chars = wcslen(wexe) + (wargs ? wcslen(wargs) : 0) + 8;
    wchar_t *wcmd = (wchar_t *)calloc(cmd_chars, sizeof(wchar_t));
    if (!wcmd) { free(wexe); free(wargs); return OC_WIN_ERR_OS; }
    if (wargs && wargs[0] != L'\0') {
        _snwprintf_s(wcmd, cmd_chars, _TRUNCATE, L"\"%s\" %s", wexe, wargs);
    } else {
        _snwprintf_s(wcmd, cmd_chars, _TRUNCATE, L"\"%s\"", wexe);
    }

    SECURITY_ATTRIBUTES sa;
    ZeroMemory(&sa, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE out_r = NULL, out_w = NULL, err_r = NULL, err_w = NULL;
    if (!CreatePipe(&out_r, &out_w, &sa, 0) || !CreatePipe(&err_r, &err_w, &sa, 0)) {
        if (out_r) CloseHandle(out_r);
        if (out_w) CloseHandle(out_w);
        if (err_r) CloseHandle(err_r);
        if (err_w) CloseHandle(err_w);
        free(wcmd); free(wexe); free(wargs);
        return OC_WIN_ERR_OS;
    }
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = out_w;
    si.hStdError = err_w;
    si.hStdInput = INVALID_HANDLE_VALUE;

    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof(pi));
    BOOL ok = CreateProcessW(wexe, wcmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    CloseHandle(out_w);
    CloseHandle(err_w);
    free(wcmd);
    free(wexe);
    free(wargs);
    if (!ok) {
        CloseHandle(out_r);
        CloseHandle(err_r);
        return OC_WIN_ERR_IO;
    }

    DWORD wait = WaitForSingleObject(pi.hProcess, timeout_ms);
    if (wait != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 124);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CloseHandle(out_r);
        CloseHandle(err_r);
        return OC_WIN_ERR_TIMEOUT;
    }

    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    if (out_exit_code) *out_exit_code = (uint32_t)code;

    if (out_stdout_utf8) (void)read_pipe_bounded(out_r, out_stdout_utf8, 256 * 1024);
    if (out_stderr_utf8) (void)read_pipe_bounded(err_r, out_stderr_utf8, 256 * 1024);

    CloseHandle(out_r);
    CloseHandle(err_r);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return OC_WIN_OK;
}

#endif /* _WIN32 */
